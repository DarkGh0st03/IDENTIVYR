import { HttpClient } from '@angular/common/http';
import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, afterNextRender, computed, inject, Injector, input, signal, viewChild } from '@angular/core';
import { Router, RouterLink } from '@angular/router';
import { visible } from '../access/access-text';
import { AuthService } from '../auth/auth.service';
import { SessionRoles } from '../auth/session-roles';
import { BindingDivergence, FindingDocument } from '../governance/governance.models';
import { ProposalFailure, REMEDIATIONS_URL, isRemediation, neverProposable, notProposable, proposalFailure } from './remediation-api';

/**
 * Proposes the deletion of the binding of a finding (M4-C, ADR-054). It sends the key of the finding and nothing else: the core
 * writes the document from what it observed. Two steps, because the first says what will be asked. Nothing is sent twice by
 * itself, and an answer that was lost is not taken for a refusal.
 */
@Component({
  selector: 'idv-propose-correction',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="panel" aria-labelledby="correction-heading" data-testid="correction">
      <h3 id="correction-heading">Correction</h3>
      @if (obstacle(); as why) {
        <p data-testid="not-proposable">No correction can be proposed from here. {{ why }}</p>
      } @else if (!open()) {
        <p>The deletion of this binding can be proposed. Another person has to approve it, outside this console.</p>
        <button #start type="button" data-testid="propose" (click)="begin()">Propose its deletion…</button>
      } @else {
        <div data-testid="proposal">
          <p #summary tabindex="-1">
            You are about to propose the deletion of the <strong>whole</strong> binding
            <bdi class="ref-id">{{ show(binding().observed.namespace) }}/{{ show(binding().observed.name) }}</bdi>, which gives
            {{ show(binding().observed.roleRef.kind) }} <bdi class="ref-id">{{ show(binding().observed.roleRef.name) }}</bdi> to service account
            <bdi class="ref-id">{{ account() }}</bdi>.
          </p>
          @if (binding().approved) {
            <p class="notice" data-testid="approved-part">
              Part of this binding was approved. The deletion removes that part too, and nothing is put back.
            </p>
          }
          <p>
            Nothing is deleted now. The core checks the binding again and sends the proposal to the approval authority. You confirm it there, and
            another person approves it. The authority accepts that only if your account and theirs are declared in its configuration, as two
            different people. This console cannot check it.
          </p>
          <p>
            <button type="button" data-testid="send-proposal" [attr.aria-disabled]="busy() ? 'true' : null" (click)="send()">
              Send the proposal</button
            >&ngsp;
            <button type="button" data-testid="cancel-proposal" [disabled]="busy()" (click)="cancel()">Cancel</button>
          </p>
        </div>
      }
      <p class="visually-hidden" role="status">{{ busy() ? 'Sending the proposal' : '' }}</p>
      @if (failure(); as f) {
        <div class="alert" role="alert" data-testid="proposal-failure" [attr.data-kind]="f.kind">
          <strong>{{ f.title }}</strong>
          <p>
            {{ f.detail }}
            @if (f.code; as code) {
              <span class="code">{{ show(code) }}</span>
            }
          </p>
          @if (f.kind === 'step-up') {
            <button type="button" data-testid="sign-in-afresh" (click)="signInAfresh()">Sign in again</button>
          } @else if (f.kind === 'uncertain' || f.code === 'already-open') {
            <p><a routerLink="/corrections">Corrections</a></p>
          }
        </div>
      }
    </section>
  `,
})
export class ProposeCorrection {
  readonly finding = input.required<FindingDocument['finding']>();
  /** The parts of the finding disagree about its state. */
  readonly doubtful = input(false);
  private readonly http = inject(HttpClient);
  private readonly router = inject(Router);
  private readonly auth = inject(AuthService);
  private readonly roles = inject(SessionRoles);
  private readonly injector = inject(Injector);
  private destroyed = false;

  private readonly start = viewChild<ElementRef<HTMLButtonElement>>('start');
  private readonly summary = viewChild<ElementRef<HTMLElement>>('summary');

  protected readonly show = visible;
  protected readonly open = signal(false);
  protected readonly busy = signal(false);
  protected readonly failure = signal<ProposalFailure | null>(null);
  /** What no evaluation can change comes first: the others tell what to wait for. */
  protected readonly obstacle = computed(
    () =>
      this.roles.whyNotAct() ??
      neverProposable(this.finding(), this.doubtful()) ??
      (this.doubtful() ? 'The parts of this finding disagree about its state. A new evaluation comes first.' : notProposable(this.finding())),
  );
  /** Read only where there is no obstacle, so the detail is one of a binding. */
  protected readonly binding = computed(() => this.finding().shown.detail as BindingDivergence);
  protected readonly account = computed(() => {
    const s = this.binding().observed.subjects[0];
    return `${visible(s.namespace ?? '')}/${visible(s.name)}`;
  });

  constructor() {
    inject(DestroyRef).onDestroy(() => (this.destroyed = true));
  }

  protected begin(): void {
    this.failure.set(null);
    this.open.set(true);
    afterNextRender(() => this.summary()?.nativeElement.focus(), { injector: this.injector });
  }

  protected cancel(): void {
    this.failure.set(null);
    this.open.set(false);
    afterNextRender(() => this.start()?.nativeElement.focus(), { injector: this.injector });
  }

  protected send(): void {
    if (this.busy()) {
      return;
    }
    this.busy.set(true);
    this.failure.set(null);
    // Not withdrawn when the page is left: the core may have recorded it already.
    this.http.post<unknown>(REMEDIATIONS_URL, { finding: this.finding().id }).subscribe({
      next: (created) => {
        this.busy.set(false);
        // An answer about another finding does not say that this proposal was recorded.
        if (!isRemediation(created) || created.summary.finding !== this.finding().id) {
          this.failure.set(proposalFailure(null));
        } else if (!this.destroyed) {
          void this.router.navigate(['/corrections/detail'], { queryParams: { id: created.summary.operation } });
        }
      },
      error: (error: unknown) => {
        this.busy.set(false);
        this.failure.set(proposalFailure(error));
      },
    });
  }

  protected signInAfresh(): Promise<void> {
    return this.auth.signInAfresh(this.router.url);
  }
}
