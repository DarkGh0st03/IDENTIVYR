import { ChangeDetectionStrategy, Component, ElementRef, computed, inject, input, signal, viewChild } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { pageResource } from '../auth/api-access';
import { ApiProblem } from '../identity/identity-api';
import { ApiError } from '../identity/identity-ui';
import { queryText } from '../identity/url-state';
import { PAGE_SIZE, auditRequest, eventNumber, isAuditPage, isVerification, readCheckpoint, verificationRequest } from './audit-api';
import { actorText, chainVerdict, findingText, outcomeText } from './audit-text';
import { Checkpoint } from './audit.models';

const ERRORS: Partial<Record<ApiProblem, string>> = {
  unavailable: 'The ledger is not available, or this reading could not be recorded in it. Nothing was concluded.',
};

/**
 * The audit events and the integrity of their chain (UIR-013), read-only. The core records every reading as an event, so
 * nothing is read again by itself, and the verification runs only when asked. The position is in the address.
 */
@Component({
  selector: 'idv-audit-page',
  imports: [ApiError, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Audit</h2>
    <p class="hint">
      The administrative actions that the core recorded, by whom and with which outcome. Every page you open here, and every verification, is
      recorded as an event too. Nothing refreshes by itself.
    </p>

    <section class="panel" aria-labelledby="chain-heading">
      <h3 id="chain-heading" #chainHeading tabindex="-1">Integrity of the chain</h3>
      <p>
        The core recomputes the whole chain. A position you wrote down earlier, outside the database, makes the check stronger: without it, a
        ledger that was rewritten or cut from its end can look intact.
      </p>
      <form class="filters" (submit)="$event.preventDefault(); verify(number.value, hash.value)">
        <label for="checkpoint-number">
          Event number (optional)
          <input #number id="checkpoint-number" data-testid="checkpoint-number" inputmode="numeric" autocomplete="off" [attr.aria-describedby]="invalid() ? 'checkpoint-problem' : null" />
        </label>
        <label for="checkpoint-hash">
          Its hash (optional)
          <input #hash id="checkpoint-hash" class="wide" data-testid="checkpoint-hash" autocomplete="off" spellcheck="false" [attr.aria-describedby]="invalid() ? 'checkpoint-problem' : null" />
        </label>
        <button type="submit" data-testid="verify">Verify the chain</button>
      </form>
      @if (invalid()) {
        <p id="checkpoint-problem" class="alert" role="alert" data-testid="checkpoint-problem">
          A checkpoint is an event number from 1 and a hash of 64 characters, 0-9 and a-f. Fill in both or neither. Nothing was asked.
        </p>
      }
      <p class="visually-hidden" role="status">{{ checking.isLoading() ? 'Verifying the chain' : '' }}</p>
      @if (check.error(); as error) {
        @if (error !== page.error()) {
          <idv-api-error [error]="error" [details]="errors" [titles]="titles" (retry)="checkAgain()" />
        }
      } @else if (checking.isLoading()) {
        <p data-testid="verifying">Verifying the chain…</p>
      } @else if (checking.hasValue()) {
        @if (report(); as r) {
          @let c = verdict()!;
          <div [class]="'verdict verdict-' + c.tone" role="status" data-testid="chain" [attr.data-tone]="c.tone">
            <span class="verdict-symbol" aria-hidden="true">{{ c.symbol }}</span>
            <div>
              <p class="verdict-title" data-testid="chain-title">{{ show(c.title) }}</p>
              <p>{{ show(c.explanation) }}</p>
              <p>Verified at {{ show(r.verifiedAt) }}, {{ r.eventCount }} events. Later events are not covered.</p>
            </div>
          </div>
          @if (r.findings.length > 0) {
            <h4>Problems</h4>
            <ul data-testid="problems">
              @for (f of r.findings; track $index) {
                <li>
                  Event {{ f.sequence }}: {{ show(finding(f.kind)) }}. <span class="code">{{ show(f.kind) }}</span> {{ show(f.detail) }}
                </li>
              }
            </ul>
            @if (r.totalFindings > r.findings.length) {
              <p data-testid="more-problems">{{ r.totalFindings }} problems in all. Only the first {{ r.findings.length }} are listed.</p>
            }
          }
          <h4>What this check shows and what it does not</h4>
          <ul data-testid="limitations">
            @for (l of r.limitations; track $index) {
              <li>{{ show(l) }}</li>
            } @empty {
              <li>The core reported no limits, although every check has some.</li>
            }
          </ul>
          @if (c.tone === 'confirmed' && r.lastHash) {
            <h4>Position to write down outside the database</h4>
            <dl class="facts" data-testid="position">
              <dt>Event number</dt>
              <dd>{{ r.lastSequence }}</dd>
              <dt>Its hash</dt>
              <dd class="digest">{{ show(r.lastHash) }}</dd>
            </dl>
          }
        } @else {
          <div class="alert" role="alert" data-testid="unknown-report">
            <strong>Unexpected response</strong>
            <p>The core answered in a form this console does not know. Conclude nothing from it.</p>
          </div>
        }
      }
    </section>

    <section class="panel" aria-labelledby="events-heading">
      <h3 id="events-heading" #eventsHeading tabindex="-1">Events</h3>
      <p class="visually-hidden" role="status" data-testid="announcement">{{ announcement() }}</p>
      <p class="notice" data-testid="not-listed">
        <strong>This is not everything that was done.</strong> Approvals are in the ledger of the approval authority, and deletions on a target in the
        one of the executor: no page shows them. The core also keeps the progress and the verification of a correction, and the evaluations of the rules,
        as evidence and not as audit events. To see how a correction ended, open <a routerLink="/corrections" data-testid="to-corrections">Corrections</a>.
      </p>
      <form class="filters" (submit)="$event.preventDefault(); goto(from.value)">
        <label for="audit-after">
          After event number
          <input #from id="audit-after" data-testid="after" inputmode="numeric" autocomplete="off" [value]="after()" />
        </label>
        <button type="submit" data-testid="go">Show</button>
      </form>
      <p>
        <a routerLink="/audit" data-testid="oldest" (click)="toEvents()">From the oldest</a> ·
        @if (latest(); as l) {
          <a routerLink="/audit" [queryParams]="{ after: l.after }" data-testid="latest" (click)="toEvents()">The latest, up to event {{ l.last }}</a>
        } @else {
          <span data-testid="latest-unknown">The core lists the oldest first. To go to the latest, verify the chain: that gives their number.</span>
        }
      </p>
      @if (start() === null) {
        <div class="alert" role="alert" data-testid="invalid-after">
          <strong>Invalid position</strong>
          <p>The position is a whole number from 0. Nothing was read.</p>
        </div>
      } @else if (page.error()) {
        <idv-api-error [error]="page.error()" [details]="errors" [titles]="titles" (retry)="readAgain()" />
      } @else if (reading.hasValue()) {
        @if (listing(); as l) {
          @if (l.events.length === 0) {
            <p data-testid="no-events">No audit event after number {{ start() }} when this was read. Reading it has recorded one.</p>
          } @else {
            <p data-testid="event-count">
              {{ l.events.length }} events, oldest first. Numbers can skip: other records share them.
              @if (l.events.length < size) {
                There was no later one when this was read.
              }
            </p>
            <div class="table-scroll" tabindex="0" role="region" aria-label="Audit events, scrollable">
              <table class="many-columns" data-testid="audit-events">
                <thead>
                  <tr>
                    <th scope="col">Number</th>
                    <th scope="col">Time (UTC)</th>
                    <th scope="col">Action</th>
                    <th scope="col">Outcome</th>
                    <th scope="col">By</th>
                    <th scope="col">On</th>
                  </tr>
                </thead>
                <tbody>
                  @for (e of l.events; track $index) {
                    <tr>
                      <td>{{ e.sequence }}</td>
                      <td>{{ show(e.occurredAt) }}</td>
                      <td>
                        <bdi class="ref-id">{{ show(e.eventType) }}</bdi>
                        <details>
                          <summary>Details<span class="visually-hidden"> of event {{ e.sequence }}</span></summary>
                          <dl class="facts">
                            <dt>Content</dt>
                            <dd class="digest"><bdi>{{ show(e.payload) }}</bdi></dd>
                            <dt>Correlation</dt>
                            <dd class="digest"><bdi>{{ show(e.correlationId) }}</bdi></dd>
                            <dt>Recorded by</dt>
                            <dd><bdi>{{ show(e.sourceComponent) }}, {{ show(e.sourceChannel) }}</bdi></dd>
                            <dt>Event</dt>
                            <dd class="digest">{{ show(e.eventId) }}</dd>
                            @for (r of e.relatedEventIds; track $index) {
                              <dt>Related event</dt>
                              <dd class="digest">{{ show(r) }}</dd>
                            }
                            <dt>Versions</dt>
                            <dd>record {{ e.schemaVersion }}, hash {{ e.hashVersion }}</dd>
                            <dt>Hash</dt>
                            <dd class="digest">{{ show(e.hash) }}</dd>
                            <dt>Hash before it</dt>
                            <dd class="digest">{{ show(e.prevHash) }}</dd>
                          </dl>
                        </details>
                      </td>
                      <td>{{ show(outcome(e.outcome)) }}</td>
                      <td>{{ show(actor(e.actorType)) }}<br /><bdi class="ref-id">{{ show(e.actorId) }}</bdi></td>
                      <td>
                        @if (e.targetType !== null) {
                          {{ show(e.targetType) }}<br /><bdi class="ref-id">{{ show(e.targetId ?? '') }}</bdi>
                        } @else {
                          Not recorded
                        }
                      </td>
                    </tr>
                  }
                </tbody>
              </table>
            </div>
            <p><a routerLink="/audit" [queryParams]="{ after: l.nextAfter }" data-testid="next" (click)="toEvents()">Events after {{ l.nextAfter }}</a></p>
          }
        } @else {
          <div class="alert" role="alert" data-testid="unknown-events">
            <strong>Unexpected response</strong>
            <p>The core answered in a form this console does not know, or with other events than those asked for. This is not an empty list.</p>
          </div>
        }
      } @else {
        <p data-testid="loading">Loading the events…</p>
      }
    </section>
  `,
})
export class AuditPage {
  private readonly router = inject(Router);
  readonly after = input('', { transform: queryText });

  protected readonly size = PAGE_SIZE;
  protected readonly errors = ERRORS;
  protected readonly titles: Partial<Record<ApiProblem, string>> = { unavailable: 'The ledger cannot be read now (503)' };
  protected readonly show = visible;
  protected readonly outcome = outcomeText;
  protected readonly actor = actorText;
  protected readonly finding = findingText;

  protected readonly start = computed(() => (this.after() === '' ? 0 : eventNumber(this.after())));
  protected readonly page = pageResource<unknown>(() => {
    const start = this.start();
    return start === null ? undefined : auditRequest(start);
  });
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value = this.reading.hasValue() ? this.reading.value() : null;
    return isAuditPage(value, this.start() ?? 0) ? value : null;
  });

  private readonly eventsHeading = viewChild.required<ElementRef<HTMLElement>>('eventsHeading');
  private readonly chainHeading = viewChild.required<ElementRef<HTMLElement>>('chainHeading');
  /** Said by a region that is always there. Errors are alerts of their own. */
  protected readonly announcement = computed(() => {
    if (this.reading.isLoading()) {
      return 'Loading the events';
    }
    const events = this.listing()?.events;
    if (events === undefined) {
      return '';
    }
    return events.length === 0 ? 'No later event' : `${events.length} events, from number ${events[0].sequence}`;
  });

  /** The verification asked for, each time a new object, so asking again runs it again. null: none was asked. */
  private readonly asked = signal<{ checkpoint: Checkpoint | null } | null>(null);
  protected readonly invalid = signal(false);
  protected readonly check = pageResource<unknown>(() => {
    const asked = this.asked();
    return asked === null ? undefined : verificationRequest(asked.checkpoint);
  });
  protected readonly checking = this.check.resource;
  protected readonly report = computed(() => {
    const value = this.checking.hasValue() ? this.checking.value() : null;
    return isVerification(value) ? value : null;
  });
  protected readonly verdict = computed(() => {
    const report = this.report();
    return report === null ? null : chainVerdict(report, this.asked()?.checkpoint ?? null);
  });
  /** Where the latest page starts, as of the verification. Other records share the numbers, so it can hold fewer events. */
  protected readonly latest = computed(() => {
    const last = this.report()?.lastSequence ?? 0;
    return last > 0 ? { last, after: Math.max(0, last - PAGE_SIZE) } : null;
  });

  protected verify(sequence: string, hash: string): void {
    const checkpoint = readCheckpoint(sequence, hash);
    this.invalid.set(checkpoint === 'invalid');
    this.asked.set(checkpoint === 'invalid' ? null : { checkpoint });
  }

  /** What was pressed goes away with the old events or the failure: the focus goes to a place that stays. */
  protected toEvents(): void {
    this.eventsHeading().nativeElement.focus();
  }

  protected readAgain(): void {
    this.toEvents();
    this.page.retry();
  }

  protected checkAgain(): void {
    this.chainHeading().nativeElement.focus();
    this.check.retry();
  }

  protected goto(value: string): void {
    void this.router.navigate(['/audit'], { queryParams: { after: value.trim() === '' ? null : value.trim() } });
  }
}
