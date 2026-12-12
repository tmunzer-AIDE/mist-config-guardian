import { TestBed, ComponentFixture } from '@angular/core/testing';
import { signal } from '@angular/core';
import { AppTimeBar } from './app-time-bar';
import { TimeContextService } from '../core/time-context.service';
import { TimelineService } from '../core/timeline.service';

describe('global time selection', () => {
  let fixture: ComponentFixture<AppTimeBar>, time: TimeContextService;
  const start = new Date('2026-01-01T00:00:00Z'),
    end = new Date('2026-01-02T00:00:00Z');
  const markers = signal([
    {
      at: '2026-01-01T12:00:00Z',
      severity: 'critical',
      label: 'Template applied',
      impact_known: false,
    },
  ]);
  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AppTimeBar],
      providers: [
        { provide: TimelineService, useValue: { bounds: signal({ start, end }), markers } },
      ],
    });
    fixture = TestBed.createComponent(AppTimeBar);
    time = TestBed.inject(TimeContextService);
    fixture.detectChanges();
  });
  afterEach(() => fixture.destroy());
  it('offers the changes of the window in the jump menu and says when it is live', () => {
    const options = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll('select option'),
    ).map((option) => option.textContent?.trim());
    expect(options[0]).toBe('Or jump to a change (1)');
    expect(options[1]).toContain('Template applied');
    expect(fixture.nativeElement.querySelector('#view-at-button').textContent).toContain('Live');
  });
  it('accepts Escape before focus has moved from the trigger to the time input', () => {
    const trigger = fixture.nativeElement.querySelector('#view-at-button');
    trigger.click();
    fixture.detectChanges();
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    trigger.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
  });

  it('goes back to live from a past view', () => {
    time.setAsOf(new Date('2026-01-01T12:00:00Z'));
    fixture.detectChanges();
    const back = Array.from(
      (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button'),
    ).find((button) => button.textContent?.trim() === 'Back to live')!;
    back.click();
    expect(time.isHistorical()).toBe(false);
  });
  it('parses the explicitly labeled time as UTC, independent of browser timezone', () => {
    const input = fixture.nativeElement.querySelector('input');
    input.value = '2026-01-01T04:05:06';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    fixture.nativeElement
      .querySelector('form')
      .dispatchEvent(new Event('submit', { cancelable: true }));
    expect(time.asOf()?.toISOString()).toBe('2026-01-01T04:05:06.000Z');
  });
  it('rejects a cleared date instead of silently using the current time', () => {
    const input = fixture.nativeElement.querySelector('input');
    input.value = '';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    fixture.nativeElement
      .querySelector('form')
      .dispatchEvent(new Event('submit', { cancelable: true }));
    fixture.detectChanges();
    expect(time.asOf()).toBeNull();
    expect(fixture.nativeElement.querySelector('[role=alert]')).not.toBeNull();
  });
  it('selects events through the menu when markers overlap', () => {
    const menu = fixture.nativeElement.querySelector('select');
    menu.value = '2026-01-01T12:00:00Z';
    menu.dispatchEvent(new Event('change'));
    expect(time.asOf()?.toISOString()).toBe('2026-01-01T12:00:00.000Z');
    expect(menu.value).toBe('');
  });
  it('rejects future dates without leaving live mode', () => {
    const input = fixture.nativeElement.querySelector('input');
    input.value = '2999-01-01T04:05';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    fixture.nativeElement
      .querySelector('form')
      .dispatchEvent(new Event('submit', { cancelable: true }));
    fixture.detectChanges();
    expect(time.asOf()).toBeNull();
    expect(fixture.nativeElement.querySelector('[role=alert]').textContent).toContain('past, in UTC');
  });
});
