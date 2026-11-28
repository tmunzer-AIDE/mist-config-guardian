//! Local accounts (`services/users.py`, `models/user.py`): lookups, the field-by-field writes that never carry a
//! stale role or status back, and the account as the API shows it.

use super::{ApiResult, iso_opt};
use bson::oid::ObjectId;
use bson::{Bson, DateTime, Document, doc};
use guardian_store::Store;
use guardian_store::documents::user::User;
use serde_json::{Value, json};

pub async fn get(store: &Store, id: ObjectId) -> ApiResult<Option<User>> {
    Ok(store
        .collection::<User>()
        .find_one(doc! { "_id": id })
        .await?)
}

pub async fn count(store: &Store) -> ApiResult<u64> {
    Ok(store.collection::<User>().count_documents(doc! {}).await?)
}

/// `write_user_fields`: set the named fields and `updated_at`, nothing else.
pub async fn write_fields(store: &Store, user: &mut User, fields: Document) -> ApiResult<()> {
    write_fields_if(store, user, Document::new(), fields)
        .await
        .map(|_| ())
}

/// `write_user_fields_if`: set the named fields only while the stored account still matches `condition`.
pub async fn write_fields_if(
    store: &Store,
    user: &mut User,
    condition: Document,
    fields: Document,
) -> ApiResult<bool> {
    let now = DateTime::now();
    let mut set = doc! { "updated_at": now };
    set.extend(fields.clone());
    let mut filter = doc! { "_id": user.id };
    let conditional = !condition.is_empty();
    filter.extend(condition);
    let result = store
        .collection::<User>()
        .update_one(filter, doc! { "$set": set })
        .await?;
    if conditional && result.modified_count != 1 {
        return Ok(false);
    }
    // Apply the same values to the copy in hand, through its stored form.
    let mut stored = bson::to_document(&*user)?;
    stored.extend(fields);
    stored.insert("updated_at", Bson::DateTime(now));
    *user = bson::from_document(stored)?;
    Ok(true)
}

/// Stamp a sign-in.
pub async fn record_login(store: &Store, user: &mut User) -> ApiResult<()> {
    write_fields(store, user, doc! { "last_login_at": DateTime::now() }).await
}

/// How many passkeys an account has registered.
pub async fn passkey_count(store: &Store, user_id: ObjectId) -> ApiResult<u64> {
    Ok(store
        .raw("webauthn_credentials")
        .count_documents(doc! { "user_id": user_id })
        .await?)
}

/// `UserResponse`: the account without credential or second-factor material.
pub fn response(user: &User, passkey_count: u64) -> Value {
    json!({
        "id": user.id.to_hex(),
        "email": user.email,
        "display_name": user.display_name,
        "role": user.role.as_str(),
        "is_active": user.is_active,
        "status": user.status.as_str(),
        "preferences": {
            "timezone": user.preferences.timezone,
            "clock": user.preferences.clock.as_str(),
            "landing_page": user.preferences.landing_page.as_str(),
        },
        "mfa_enabled": user.totp.is_some(),
        "passkey_count": passkey_count,
        "last_login_at": iso_opt(user.last_login_at),
    })
}
