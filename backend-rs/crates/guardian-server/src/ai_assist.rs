//! AI assistance on a comparison (`services/ai_assist.py`): a summary of what one version changes, and answers to
//! questions about it, built only from the redacted evidence package.
//!
//! A summary is kept for fifteen minutes per comparison and configured model, so reopening a comparison does not
//! ask the provider again; `regenerate` asks anyway. Every request to the provider gets its own audit row, and a
//! summary served from that memory gets none.

use crate::ai_provider::{Completion, Message, ProviderError, ResponseFormat};
use crate::ai_settings::{self, AuditRecord, Runtime};
use crate::config::Settings;
use bson::DateTime;
use bson::oid::ObjectId;
use guardian_core::ai_evidence::{
    Card, FOLLOWUP_SYSTEM_PROMPT, SUMMARY_SYSTEM_PROMPT, followup_prompt, parse_summary,
    summary_prompt,
};
use guardian_core::capture::py_strip;
use guardian_core::diffing::ConfigurationDiff;
use guardian_core::vault::Vault;
use guardian_store::Store;
use guardian_store::documents::application::AiPurpose;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// `SUMMARY_CACHE_TTL_SECONDS`.
pub const SUMMARY_CACHE_TTL: Duration = Duration::from_secs(900);
/// `SUMMARY_CACHE_SIZE`.
pub const SUMMARY_CACHE_SIZE: usize = 128;

const DISABLED: &str = "AI assistance is disabled; deterministic comparison remains available";

/// Why assistance produced nothing: unavailable is a 409, refused evidence and provider failures a 502.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssistError {
    Unavailable(String),
    Evidence(String),
    Provider(String),
}

/// `DiffSubject`: the comparison a request is bound to, and who asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subject {
    pub organization_id: ObjectId,
    pub from_version_id: ObjectId,
    pub to_version_id: ObjectId,
    pub user_id: Option<ObjectId>,
}

impl Subject {
    /// `subject_id`: the compared pair.
    pub fn subject_id(&self) -> String {
        format!("{}->{}", self.from_version_id, self.to_version_id)
    }
}

/// `AiDiffSummaryResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub summary: String,
    pub model: String,
    pub generated_at: DateTime,
    pub cards: Vec<Card>,
    pub duration_ms: i64,
    pub cached: bool,
}

/// `AiDiffFollowupResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub question: String,
    pub answer: String,
    pub model: String,
    pub generated_at: DateTime,
    pub duration_ms: i64,
}

type CacheKey = (ObjectId, ObjectId, ObjectId, String);

/// `_SUMMARY_CACHE`: recent summaries in insertion order. The oldest gives way when it is full; an expired one is
/// dropped only when it is asked for, as in Python.
#[derive(Debug, Default)]
pub struct SummaryCache {
    entries: Mutex<Vec<(CacheKey, Summary, Instant)>>,
}

impl SummaryCache {
    /// `_cache_get`.
    pub fn get(&self, key: &CacheKey, now: Instant) -> Option<Summary> {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let position = entries.iter().position(|(k, _, _)| k == key)?;
        if entries[position].2 <= now {
            entries.remove(position);
            return None;
        }
        Some(entries[position].1.clone())
    }

    /// `_cache_put`: a key already kept keeps its place, though the oldest still gives way when the memory is full.
    pub fn put(&self, key: CacheKey, summary: Summary, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= SUMMARY_CACHE_SIZE {
            entries.remove(0);
        }
        let expires_at = now + SUMMARY_CACHE_TTL;
        match entries.iter_mut().find(|(k, _, _)| *k == key) {
            Some(entry) => {
                entry.1 = summary;
                entry.2 = expires_at;
            }
            None => entries.push((key, summary, expires_at)),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a request needs from the application.
pub struct Context<'a> {
    pub store: &'a Store,
    pub vault: &'a Vault,
    pub settings: &'a Settings,
    pub cache: &'a SummaryCache,
}

/// `_runtime`: the enabled provider, or why there is none.
async fn runtime(context: &Context<'_>) -> anyhow::Result<Result<Runtime, AssistError>> {
    Ok(
        match ai_settings::enabled_runtime(context.store, context.settings, context.vault).await? {
            Ok(Some(runtime)) => Ok(runtime),
            Ok(None) => Err(AssistError::Unavailable(DISABLED.into())),
            Err(error) => Err(AssistError::Unavailable(error.0)),
        },
    )
}

/// `_call`: one completion, audited with the provider's own duration on success and the elapsed time on failure.
async fn call(
    context: &Context<'_>,
    runtime: &Runtime,
    messages: &[Message],
    subject: &Subject,
    purpose: AiPurpose,
    format: &ResponseFormat,
) -> anyhow::Result<Result<Completion, ProviderError>> {
    let provider = runtime.provider(context.settings);
    let started = Instant::now();
    let result = provider
        .complete(messages, Some(runtime.max_response_tokens), format)
        .await;
    let mut record = match &result {
        Ok(completion) => {
            let mut record = AuditRecord::of(purpose, runtime, started, None, Some(completion));
            record.duration_ms = completion.duration_ms;
            record
        }
        Err(error) => AuditRecord::of(purpose, runtime, started, Some(error.0.clone()), None),
    };
    record.organization_id = Some(subject.organization_id);
    record.user_id = subject.user_id;
    record.subject_id = Some(subject.subject_id());
    ai_settings::record(context.store, record).await?;
    Ok(result)
}

/// `summarize_diff`: a recent summary of the same comparison and model when there is one, unless `regenerate`.
pub async fn summarize(
    context: &Context<'_>,
    diff: &ConfigurationDiff,
    subject: &Subject,
    regenerate: bool,
) -> anyhow::Result<Result<Summary, AssistError>> {
    let runtime = match runtime(context).await? {
        Ok(runtime) => runtime,
        Err(error) => return Ok(Err(error)),
    };
    let key = (
        subject.organization_id,
        subject.from_version_id,
        subject.to_version_id,
        runtime.model.clone(),
    );
    if !regenerate && let Some(cached) = context.cache.get(&key, Instant::now()) {
        return Ok(Ok(Summary {
            cached: true,
            ..cached
        }));
    }
    let prompt = match summary_prompt(diff) {
        Ok(prompt) => prompt,
        Err(error) => return Ok(Err(AssistError::Evidence(error.to_string()))),
    };
    let messages = [
        Message::new("system", SUMMARY_SYSTEM_PROMPT),
        Message::new("user", prompt),
    ];
    let completion = match call(
        context,
        &runtime,
        &messages,
        subject,
        AiPurpose::DiffSummary,
        &ResponseFormat::JsonObject,
    )
    .await?
    {
        Ok(completion) => completion,
        Err(error) => return Ok(Err(AssistError::Provider(error.0))),
    };
    let (summary, cards) = parse_summary(&completion.content);
    let summary = Summary {
        summary,
        model: completion.model,
        generated_at: DateTime::now(),
        cards,
        duration_ms: completion.duration_ms,
        cached: false,
    };
    context.cache.put(key, summary.clone(), Instant::now());
    Ok(Ok(summary))
}

/// `answer_followup`: one question against the fixed comparison, answered in plain text.
pub async fn answer(
    context: &Context<'_>,
    diff: &ConfigurationDiff,
    subject: &Subject,
    question: &str,
) -> anyhow::Result<Result<Answer, AssistError>> {
    let runtime = match runtime(context).await? {
        Ok(runtime) => runtime,
        Err(error) => return Ok(Err(error)),
    };
    let prompt = match followup_prompt(diff, question) {
        Ok(prompt) => prompt,
        Err(error) => return Ok(Err(AssistError::Evidence(error.to_string()))),
    };
    let messages = [
        Message::new("system", FOLLOWUP_SYSTEM_PROMPT),
        Message::new("user", prompt),
    ];
    let completion = match call(
        context,
        &runtime,
        &messages,
        subject,
        AiPurpose::DiffFollowup,
        &ResponseFormat::Text,
    )
    .await?
    {
        Ok(completion) => completion,
        Err(error) => return Ok(Err(AssistError::Provider(error.0))),
    };
    Ok(Ok(Answer {
        question: question.to_string(),
        answer: py_strip(&completion.content).to_string(),
        model: completion.model,
        generated_at: DateTime::now(),
        duration_ms: completion.duration_ms,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn summary(text: &str) -> Summary {
        Summary {
            summary: text.into(),
            model: "m".into(),
            generated_at: DateTime::from_millis(0),
            cards: Vec::new(),
            duration_ms: 1,
            cached: false,
        }
    }

    fn key(n: u8) -> CacheKey {
        let id = ObjectId::from_bytes([n; 12]);
        (id, id, id, "m".into())
    }

    #[test]
    fn a_summary_is_kept_for_fifteen_minutes() {
        let cache = SummaryCache::default();
        let now = Instant::now();
        cache.put(key(1), summary("a"), now);
        let almost = now + Duration::from_millis(899_999);
        assert_eq!(
            cache.get(&key(1), almost).map(|s| s.summary),
            Some("a".into())
        );
        assert_eq!(cache.get(&key(1), now + Duration::from_secs(900)), None);
        // An expired summary is dropped when asked for.
        assert!(cache.is_empty());
        let other = (key(1).0, key(1).1, key(1).2, "other".to_string());
        cache.put(key(1), summary("a"), now);
        assert_eq!(cache.get(&other, now), None);
    }

    #[test]
    fn the_oldest_summary_gives_way_when_the_memory_is_full() {
        let cache = SummaryCache::default();
        let now = Instant::now();
        for n in 0..128 {
            cache.put(key(n), summary("x"), now);
        }
        assert_eq!(cache.len(), 128);
        // Replacing a kept summary still makes room first, and keeps its place.
        cache.put(key(5), summary("again"), now);
        assert_eq!(cache.len(), 127);
        assert!(cache.get(&key(0), now).is_none());
        assert_eq!(
            cache.get(&key(5), now).map(|s| s.summary),
            Some("again".into())
        );
        cache.put(key(200), summary("new"), now);
        cache.put(key(201), summary("newer"), now);
        assert!(cache.get(&key(1), now).is_none());
        assert!(cache.get(&key(2), now).is_some());
        assert!(cache.get(&key(201), now).is_some());
    }
}
