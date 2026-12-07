import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { ComponentFixture, TestBed } from '@angular/core/testing';

import { ExplainChange } from './explain-change';

const SUMMARY = {
  summary: 'Moves the Guest WLAN to VLAN 30.',
  model: 'gemma',
  generated_at: '2026-12-07T12:00:00Z',
  cards: [{ kind: 'flag', level: 'warn', text: '<b>Check the DHCP scope</b>', field: 'vlan_id' }],
  duration_ms: 900,
  cached: false,
  disclaimer: 'AI-generated, check before acting.',
};

describe('ExplainChange', () => {
  let http: HttpTestingController;
  let fixture: ComponentFixture<ExplainChange>;

  async function render(
    status: { enabled: boolean; automatic_summaries: boolean } | null,
  ): Promise<HTMLElement> {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
    fixture = TestBed.createComponent(ExplainChange);
    fixture.componentRef.setInput('organizationId', 'o1');
    fixture.componentRef.setInput('fromVersionId', 'v1');
    fixture.componentRef.setInput('toVersionId', 'v2');
    fixture.detectChanges();
    const request = http.expectOne('/api/v1/ai/status');
    if (status) request.flush(status);
    else request.flush({}, { status: 500, statusText: 'Server Error' });
    await settle();
    return fixture.nativeElement as HTMLElement;
  }

  afterEach(() => {
    try {
      http.verify();
    } finally {
      TestBed.resetTestingModule();
    }
  });

  async function settle(): Promise<void> {
    for (let i = 0; i < 3; i++) {
      await new Promise((resolve) => setTimeout(resolve));
      await fixture.whenStable();
      fixture.detectChanges();
    }
  }

  function button(element: HTMLElement, text: string): HTMLButtonElement | undefined {
    return Array.from(element.querySelectorAll('button')).find((b) =>
      b.textContent?.includes(text),
    );
  }

  it('hides itself when AI is off', async () => {
    const element = await render({ enabled: false, automatic_summaries: false });
    expect(button(element, 'Explain this change')).toBeUndefined();
  });

  it('offers the button when the status is unknown, and explains on click with text only', async () => {
    const element = await render(null);
    button(element, 'Explain this change')!.click();
    const request = http.expectOne('/api/v1/ai/diff-summary');
    expect(request.request.body).toEqual({
      organization_id: 'o1',
      from_version_id: 'v1',
      to_version_id: 'v2',
    });
    request.flush(SUMMARY);
    await settle();
    expect(element.textContent).toContain('Moves the Guest WLAN to VLAN 30.');
    expect(element.textContent).toContain('<b>Check the DHCP scope</b>');
    expect(element.querySelector('b')).toBeNull();
    expect(element.textContent).toContain('vlan_id');
  });

  it('runs by itself when automatic summaries are on, and answers a question', async () => {
    const element = await render({ enabled: true, automatic_summaries: true });
    http.expectOne('/api/v1/ai/diff-summary').flush(SUMMARY);
    await settle();
    const input = element.querySelector<HTMLInputElement>(
      'input[aria-label="Ask about this change"]',
    )!;
    input.value = 'Will clients reconnect?';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    button(element, 'Ask')!.click();
    const request = http.expectOne('/api/v1/ai/diff-followup');
    expect(request.request.body.question).toBe('Will clients reconnect?');
    request.flush({
      question: 'Will clients reconnect?',
      answer: 'Yes, once.',
      model: 'gemma',
      generated_at: '2026-12-07T12:01:00Z',
      duration_ms: 500,
      disclaimer: 'AI-generated',
    });
    await settle();
    expect(element.textContent).toContain('Yes, once.');
  });

  it('hides itself after the API says AI is not configured', async () => {
    const element = await render(null);
    button(element, 'Explain this change')!.click();
    http
      .expectOne('/api/v1/ai/diff-summary')
      .flush({ detail: 'off' }, { status: 409, statusText: 'Conflict' });
    await settle();
    expect(button(element, 'Explain this change')).toBeUndefined();
  });
});
