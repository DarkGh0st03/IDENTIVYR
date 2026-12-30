import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { textOf } from '../governance/governance-text';
import { ObjectRefView } from '../governance/governance-ui';
import { Credential, CredentialPage } from './credentials.models';
import {
  AGE_TEXT, PERSISTENT_TEXT, READING_TEXT, SYSTEM_TEXT, accountExpiryText, changedText, contextLines, existenceText, expiryText, isPartial, notReadMeaning,
  secretField, wordsOf,
} from './credentials-text';

/** What could not be read, before any list: whoever reads the list has to know what it cannot hold. */
@Component({
  selector: 'idv-credential-coverage',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let d = page();
    <div [class.notice]="partial()" data-testid="coverage">
      @if (partial()) {
        <strong>Not everything was read, or it is not recent</strong>
      } @else {
        <p>Every source was read completely, and recently.</p>
      }
      @for (m of d.missing.sources; track $index) {
        <p data-testid="not-read">
          @if (m.source) {
            <strong>{{ show(m.source) }}</strong>:&ngsp;
          }
          {{ meaning(m.reason) ?? show(m.detail) }} <span class="code">{{ show(m.reason) }}</span>
        </p>
      }
      @if (d.missing.objects.length > 0) {
        <ul data-testid="not-read-objects">
          @for (o of d.missing.objects; track $index) {
            <li><strong>{{ show(o.source) }}</strong>, {{ o.count }}: {{ meaning(o.reason) ?? '' }} <span class="code">{{ show(o.reason) }}</span></li>
          }
        </ul>
        @if (linked()) {
          <p><a routerLink="/credentials" [queryParams]="missingQuery()" data-testid="to-missing">Show these objects one by one</a></p>
        }
      }
      <details>
        <summary>{{ d.sources.length === 1 ? 'The source' : d.sources.length + ' sources' }}</summary>
        <ul data-testid="sources">
          @for (s of d.sources; track s.source) {
            <li>
              {{ show(s.source) }} ({{ text(texts.system, s.system) }}): {{ text(texts.reading, s.reading) }}; {{ text(texts.age, s.age) }}.
              @if (s.runInProgress) {
                A reading is in progress: its result is not here yet.
              }
            </li>
          }
        </ul>
      </details>
    </div>
  `,
})
export class CredentialCoverage {
  readonly page = input.required<CredentialPage>();
  /** The filters that the link keeps, or null for no link. */
  readonly missingQuery = input<Record<string, string> | null>(null);
  protected readonly linked = computed(() => this.missingQuery() !== null);
  protected readonly partial = computed(() => isPartial(this.page()));
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly meaning = notReadMeaning;
  protected readonly texts = { system: SYSTEM_TEXT, reading: READING_TEXT, age: AGE_TEXT };
}

/** The entries of one page. No cell judges: it says what the source said when it was read. */
@Component({
  selector: 'idv-credential-rows',
  imports: [ObjectRefView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="table-scroll" tabindex="0" role="region" aria-label="Credentials, scrollable">
      <table class="many-columns" data-testid="credentials">
        <thead>
          <tr>
            <th scope="col">Account</th>
            <th scope="col">Credential</th>
            <th scope="col">Last changed (UTC)</th>
            <th scope="col">Expiry (UTC)</th>
            <th scope="col">Persistence</th>
            <th scope="col">Observed at (UTC)</th>
          </tr>
        </thead>
        <tbody>
          @for (c of entries(); track $index) {
            <tr>
              <td>
                <bdi class="ref-id">{{ c.subject.namespace ? show(c.subject.namespace) + ' / ' : '' }}{{ c.subject.name ? show(c.subject.name) : '(name not observed)' }}</bdi>
                <br /><idv-object-ref [ref]="{ source: c.source, type: c.subject.kind, nativeId: c.subject.id }" />
              </td>
              <td>
                @if (c.secret; as s) {
                  Secret <bdi class="ref-id">{{ show(s.name) }}</bdi>, {{ field(s.field) }}
                } @else {
                  {{ c.type === 'password' ? 'Password' : show(c.type) }}. {{ existence(c.existence) }}.
                }
                @for (line of context(c); track $index) {
                  <br /><span class="hint">{{ line }}</span>
                }
              </td>
              @if (c.secret) {
                <td colspan="3">The account names this Secret. It was not read, and may not exist: nothing else is known of it.</td>
              } @else {
                <td>{{ changed(c.changedAt) }}</td>
                <td>
                  Password: {{ expiry(c.passwordExpiry) }}<br />Account: {{ accountExpiry(c) }}
                </td>
                <td>{{ text(persistentText, c.persistent) }}</td>
              }
              <td>{{ c.observedAt }}</td>
            </tr>
          }
        </tbody>
      </table>
    </div>
    @if (words().length > 0) {
      <details>
        <summary>What these words mean</summary>
        <dl class="facts" data-testid="words">
          @for (w of words(); track w[0]) {
            <dt>{{ w[0] }}</dt>
            <dd>{{ w[1] }}</dd>
          }
        </dl>
      </details>
    }
  `,
})
export class CredentialRows {
  readonly entries = input.required<readonly Credential[]>();
  protected readonly words = computed(() => wordsOf(this.entries()));
  protected readonly show = visible;
  protected readonly text = textOf;
  protected readonly persistentText = PERSISTENT_TEXT;
  protected readonly field = secretField;
  protected readonly context = contextLines;
  protected readonly changed = changedText;
  protected readonly expiry = expiryText;
  protected readonly accountExpiry = accountExpiryText;
  protected readonly existence = existenceText;
}
