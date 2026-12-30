import { ChangeDetectionStrategy, Component, computed, inject, input, output } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { AuthService } from '../auth/auth.service';
import { SessionRoles } from '../auth/session-roles';
import { ApiProblem, NO_ROLE_TEXT, PROBLEM_TEXT, classifyError, retryAfterSeconds } from './identity-api';
import { CorrelationOutcome, Evidence, EvidenceCurrency, PrincipalRef } from './identity.models';
import { APPLICABILITY_TEXT, CURRENCY_TEXT, OUTCOME_TEXT, codeText, principalQuery } from './view-model';

/** The specific state of a failed request, with a manual retry where retrying can help. */
@Component({
  selector: 'idv-api-error',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="alert" role="alert" data-testid="api-error" [attr.data-problem]="problem()">
      <strong>{{ titles()[problem()] ?? text().title }}</strong>
      <p>{{ details()[problem()] ?? text().detail }}</p>
      @if (wait(); as seconds) {
        <p data-testid="retry-after">Wait at least {{ seconds }} {{ seconds === 1 ? 'second' : 'seconds' }} before you retry.</p>
      }
      @if (text().retryable) {
        <button type="button" data-testid="retry" (click)="retry.emit()">Retry</button>
      } @else if (problem() === 'unauthenticated') {
        <button type="button" data-testid="sign-in-again" (click)="signInAgain()">Sign in again</button>
      }
    </div>
  `,
})
export class ApiError {
  readonly error = input.required<unknown>();
  /** What a problem means for this page, where the general text would not fit. */
  readonly details = input<Partial<Record<ApiProblem, string>>>({});
  readonly titles = input<Partial<Record<ApiProblem, string>>>({});
  readonly retry = output<void>();
  protected readonly problem = computed(() => classifyError(this.error()));
  protected readonly text = computed(() => (this.problem() === 'forbidden' && this.roles.none() ? NO_ROLE_TEXT : PROBLEM_TEXT[this.problem()]));
  protected readonly wait = computed(() => retryAfterSeconds(this.error()));
  private readonly roles = inject(SessionRoles);
  private readonly auth = inject(AuthService);
  private readonly router = inject(Router);

  protected signInAgain(): Promise<void> {
    return this.auth.signIn(this.router.url);
  }
}

/** The pages of a list that is already here. The button for the way that ends goes off: the focus must not go with it. */
@Component({
  selector: 'idv-pager',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <nav class="pager" aria-label="Pages">
      <button type="button" data-testid="previous" [disabled]="page() <= 1" (click)="go(page() - 1, place)">Previous</button>
      <span #place tabindex="-1" data-testid="place">Page {{ page() }} of {{ pages() }}</span>
      <button type="button" data-testid="next" [disabled]="page() >= pages()" (click)="go(page() + 1, place)">Next</button>
    </nav>
  `,
})
export class Pager {
  readonly page = input.required<number>();
  readonly pages = input.required<number>();
  readonly turn = output<number>();

  protected go(to: number, place: HTMLElement): void {
    if (to <= 1 || to >= this.pages()) {
      place.focus();
    }
    this.turn.emit(to);
  }
}

/** An association outcome with its currency, by name: never colour alone. */
@Component({
  selector: 'idv-outcome',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span class="tag" [class]="'tag tag-' + outcome().toLowerCase()" [title]="outcomeText().explanation" data-testid="outcome">{{
      outcomeText().label
    }}</span>
    @if (currency(); as c) {
      <span class="tag tag-currency" [title]="currencyText(c).explanation" data-testid="currency">{{ currencyText(c).label }}</span>
    }
  `,
})
export class Outcome {
  readonly outcome = input.required<CorrelationOutcome>();
  readonly currency = input<EvidenceCurrency | null>(null);
  protected readonly outcomeText = computed(() => OUTCOME_TEXT[this.outcome()] ?? { label: this.outcome(), explanation: '' });
  protected currencyText(c: EvidenceCurrency) {
    return CURRENCY_TEXT[c] ?? { label: c, explanation: '' };
  }
}

/** Evidence applicability, findings and latest run of an item, as the API reports them. */
@Component({
  selector: 'idv-evidence',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <dl class="facts" data-testid="evidence">
      <dt>Evidence</dt>
      <dd>{{ applicability() }}</dd>
      <dt>Latest run</dt>
      <dd>{{ evidence().latestRun ?? 'Not reported' }}</dd>
      <dt>Findings</dt>
      <dd>
        @for (f of evidence().findings; track $index) {
          <span class="code">{{ code(f) }}</span>
        } @empty {
          None reported
        }
      </dd>
    </dl>
  `,
})
export class EvidenceView {
  readonly evidence = input.required<Evidence>();
  protected readonly applicability = computed(
    () => APPLICABILITY_TEXT[this.evidence().applicability] ?? this.evidence().applicability,
  );
  protected code(value: string): string {
    return codeText(value);
  }
}

/** A link to a principal or reference detail, showing source, type and native id. */
@Component({
  selector: 'idv-principal-link',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<a [routerLink]="['/principals/detail']" [queryParams]="query()" class="ref"
    ><span class="ref-source">{{ refValue().source }}</span><span class="ref-sep"> / </span><span class="ref-type">{{ refValue().type }}</span>
    <span class="ref-id">{{ refValue().nativeId }}</span></a
  >`,
})
export class PrincipalLink {
  readonly refValue = input.required<PrincipalRef>({ alias: 'ref' });
  protected readonly query = computed(() => principalQuery(this.refValue()));
}

/** Reason or finding codes, made readable, verbatim otherwise. */
@Component({
  selector: 'idv-codes',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @for (c of codes(); track $index) {
      <span class="code">{{ text(c) }}</span>
    } @empty {
      <span class="muted">{{ empty() }}</span>
    }
  `,
})
export class Codes {
  readonly codes = input.required<readonly string[]>();
  readonly empty = input('None reported');
  protected text(value: string): string {
    return codeText(value);
  }
}
