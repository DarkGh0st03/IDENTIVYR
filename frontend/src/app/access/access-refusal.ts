import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { classifyError, retryAfterSeconds } from '../identity/identity-api';
import { ApiError } from '../identity/identity-ui';
import { ACCESS_PROBLEM_TEXT, classifyAccessError, refusalOf } from './access-api';
import { visible } from './access-text';
import { refusalAdvice } from './reach-text';

/**
 * A request of the access API that got no answer. It looks like none of the outcomes and says that it is none of them.
 * The session's refusals, the limit on requests and a network failure are presented as everywhere else in the console.
 */
@Component({
  selector: 'idv-access-refusal',
  imports: [ApiError],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (shared()) {
      <idv-api-error [error]="error()" (retry)="retry.emit()" />
    } @else {
      <div class="alert" role="alert" data-testid="access-refusal" [attr.data-problem]="problem()">
        <strong>No answer: {{ text().title }}</strong>
        <p>{{ text().detail }}</p>
        @if (refusal(); as r) {
          <p>The core says: {{ show(r.why) }} <span class="code" data-testid="refusal-code">{{ show(r.code) }}</span></p>
        } @else {
          <p>The response carries no explanation.</p>
        }
        @if (advice(); as what) {
          <p data-testid="advice">{{ what }}</p>
        }
        @if (wait(); as seconds) {
          <p data-testid="retry-after">Wait at least {{ seconds }} {{ seconds === 1 ? 'second' : 'seconds' }} before you ask again.</p>
        }
        <p data-testid="no-conclusion">{{ conclusion() }}</p>
        @if (text().retryable) {
          <button type="button" data-testid="retry" (click)="retry.emit()">Ask again</button>
        }
      </div>
    }
  `,
})
export class AccessRefusalView {
  readonly error = input.required<unknown>();
  /** The domain of the question, where there was one: the same code can ask for another thing. */
  readonly domain = input<string>();
  /** What this is not. */
  readonly conclusion = input('Nothing was concluded about access: this is neither a denial nor "not determinable".');
  readonly retry = output<void>();
  protected readonly shared = computed(() => ['unauthenticated', 'forbidden', 'network', 'too-many-requests'].includes(classifyError(this.error())));
  protected readonly problem = computed(() => classifyAccessError(this.error()));
  protected readonly text = computed(() => ACCESS_PROBLEM_TEXT[this.problem()]);
  protected readonly refusal = computed(() => refusalOf(this.error()));
  protected readonly advice = computed(() => refusalAdvice(this.refusal()?.code, this.domain()));
  protected readonly wait = computed(() => retryAfterSeconds(this.error()));
  protected readonly show = visible;
}
