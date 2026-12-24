import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { ApiProblem, isPrincipalRef } from '../identity/identity-api';
import { principalQuery } from '../identity/view-model';
import { EvaluationSummary, Finding, FindingException, ObjectRef, Reason } from './governance.models';
import { blindSpots, isBlind, reasonMeaning } from './governance-text';

/** The types of the accounts and groups that have a page of their own. No name is stored with a finding (ADR-043). */
const PRINCIPAL_TYPES: ReadonlySet<string> = new Set(['ad.user', 'ad.group', 'ad.computer', 'ad.service-account', 'k8s.service-account', 'pg.role']);

export const GOVERNANCE_TITLES: Partial<Record<ApiProblem, string>> = { 'not-found': 'No such finding was recorded (404)' };

/** What the general problems mean for the pages of findings. */
export const GOVERNANCE_ERRORS: Partial<Record<ApiProblem, string>> = {
  'not-found': 'No evaluation has recorded this finding. This says nothing about the object.',
  'invalid-request': 'The core did not accept the values in the address.',
  unavailable: 'The history of the evaluations, or the ledger that records this reading, is not available. Nothing was concluded.',
};

/** A native reference, linked to its principal page where there is one. */
@Component({
  selector: 'idv-object-ref',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (query(); as params) {
      <a [routerLink]="['/principals/detail']" [queryParams]="params" class="ref"
        ><span class="ref-source">{{ show(ref().source) }}</span><span class="ref-sep"> / </span><span class="ref-type">{{ show(ref().type) }}</span>
        <bdi class="ref-id">{{ show(ref().nativeId) }}</bdi></a
      >
    } @else {
      <span class="ref"
        ><span class="ref-source">{{ show(ref().source) }}</span><span class="ref-sep"> / </span><span class="ref-type">{{ show(ref().type) }}</span>
        <bdi class="ref-id">{{ show(ref().nativeId) }}</bdi></span
      >
    }
  `,
})
export class ObjectRefView {
  readonly ref = input.required<ObjectRef>();
  protected readonly show = visible;
  protected readonly query = computed(() => {
    const ref = this.ref();
    return PRINCIPAL_TYPES.has(ref.type) && isPrincipalRef(ref) ? principalQuery(ref) : null;
  });
}

/** Reasons with their meaning, each once: a blind control can name the same one for dozens of places. An unknown code is shown as it is. */
@Component({
  selector: 'idv-reasons',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <ul class="coded">
      @for (r of grouped(); track r[0]) {
        <li>
          {{ meaning(r[0]) ?? '' }} <span class="code">{{ show(r[0]) }}</span>
          @if (r[1].length === 1) {
            <bdi class="ref-id">{{ show(r[1][0]) }}</bdi>
          } @else if (r[1].length > 1) {
            <details>
              <summary>{{ r[1].length }} places</summary>
              <ul>
                @for (d of r[1]; track $index) {
                  <li><bdi class="ref-id">{{ show(d) }}</bdi></li>
                }
              </ul>
            </details>
          }
        </li>
      } @empty {
        <li>None reported.</li>
      }
    </ul>
  `,
})
export class Reasons {
  readonly reasons = input.required<readonly Reason[]>();
  protected readonly grouped = computed<[string, string[]][]>(() => {
    const places = new Map<string, string[]>();
    for (const { code, detail } of this.reasons()) {
      places.set(code, [...(places.get(code) ?? []), ...(detail ? [detail] : [])]);
    }
    return [...places];
  });
  protected readonly show = visible;
  protected readonly meaning = reasonMeaning;
}

/** An exception accepts a finding for a time: it neither solves nor hides it. */
@Component({
  selector: 'idv-exception',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <span class="tag" [class.tag-candidate]="expired()" data-testid="exception">{{ expired() ? 'Exception expired' : 'Exception' }}</span>&ngsp;
    <span>until {{ exception().expiresAt }}, approved by <bdi>{{ show(exception().approvedBy) }}</bdi>: <bdi>{{ show(exception().reason) }}</bdi></span>
  `,
})
export class ExceptionView {
  readonly exception = input.required<Omit<FindingException, 'expired'> & { expired?: boolean }>();
  protected readonly expired = computed(() => this.exception().expired === true);
  protected readonly show = visible;
}

/**
 * The evaluation every page of findings speaks of: when it was, what it could not judge, and whether the sources have
 * moved since. Without one, the page says that nothing was ever evaluated, which is not "no problem".
 */
@Component({
  selector: 'idv-evaluation-line',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (evaluation(); as e) {
      <p class="evaluation-line" data-testid="evaluation-line">Evaluation {{ e.sequence }} of {{ e.evaluatedAt }}</p>
      @if (doubtful()) {
        <p class="notice" data-testid="doubtful">
          <strong>This evaluation contradicts itself.</strong> Its counts and what it lists do not agree, so it is not known how much could be
          evaluated: conclude nothing about compliance.
        </p>
      } @else {
        <p [class.notice]="blind()" data-testid="blind-spots">{{ text() }}</p>
      }
      @if (e.sourcesChangedSince.length > 0) {
        <p class="notice" data-testid="outdated">
          <strong>This evaluation is older than the observations.</strong> Changed since: {{ changed() }}. What
          follows may no longer be true.
        </p>
      }
    } @else {
      <div class="notice" data-testid="never-evaluated">
        <strong>Never evaluated</strong>
        <p>The governance rules have not been run yet. Nothing is known about compliance: this does not mean that there are no problems.</p>
      </div>
    }
  `,
})
export class EvaluationLine {
  readonly evaluation = input.required<EvaluationSummary | null>();
  /** The rest of the answer disagrees with these counts. */
  readonly doubtful = input(false);
  protected readonly text = computed(() => {
    const e = this.evaluation();
    return e === null ? '' : blindSpots(e);
  });
  protected readonly changed = computed(() => (this.evaluation()?.sourcesChangedSince ?? []).map(visible).join(', '));
  protected readonly blind = computed(() => {
    const e = this.evaluation();
    return e !== null && isBlind(e);
  });
}

/** What a finding is about, in the words the core stored: the name of a binding, or the reference of anything else. */
@Component({
  selector: 'idv-finding-object',
  imports: [ObjectRefView],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @if (finding().name !== null) {
      <bdi class="ref-id" data-testid="binding-name">{{ show(finding().namespace ?? '') }}/{{ show(finding().name ?? '') }}</bdi>
      <br />
    }
    <idv-object-ref [ref]="finding().object" />
    @if (finding().related; as group) {
      <div class="related">in <idv-object-ref [ref]="group" /></div>
    }
  `,
})
export class FindingObject {
  readonly finding = input.required<Finding>();
  protected readonly show = visible;
}
