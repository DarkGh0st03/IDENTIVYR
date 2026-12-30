import { ChangeDetectionStrategy, Component, ElementRef, computed, input, linkedSignal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { AccessRefusalView } from '../access/access-refusal';
import { pageResource } from '../auth/api-access';
import { PrincipalRef } from '../identity/identity.models';
import { Credential, CredentialPage } from './credentials.models';
import { NO_FILTER, credentialsRequest, isCredentialPage } from './credentials-api';
import { CredentialCoverage, CredentialRows } from './credentials-parts';
import { whyNoneText } from './credentials-text';
import { FIRST } from './list-place';

/** The credentials of one account, on its own page. They are read when somebody asks: it takes a turn among the questions about access. */
@Component({
  selector: 'idv-account-credentials',
  imports: [AccessRefusalView, CredentialCoverage, CredentialRows, RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <section class="panel" aria-labelledby="credentials-heading">
      <h3 id="credentials-heading">Credentials</h3>
      <p>
        <button type="button" data-testid="read-credentials" (click)="read()">{{ asked() ? 'Read again' : 'Read what is known of its credentials' }}</button>
      </p>
      <p class="visually-hidden" role="status" data-testid="credentials-announcement">{{ announcement() }}</p>
      <div #results tabindex="-1" role="region" aria-label="Credentials of this account" data-testid="account-credentials">
        @if (page.error()) {
          <idv-access-refusal [error]="page.error()" conclusion="There is no list. This does not mean that the account has no credentials." (retry)="page.retry()" />
        } @else if (!asked()) {
          <p class="hint">Nothing was asked yet.</p>
        } @else if (reading.hasValue()) {
          @if (listing(); as d) {
            <p class="evaluation-line">As of {{ d.evaluatedAt }}</p>
            @if (d.whyNone; as why) {
              <p data-testid="why-none"><strong>There is no entry for this object.</strong> {{ whyNone(why) }} This does not mean that it has no credentials.</p>
            } @else {
              <p>What the source said when it was observed, against the time above. A password can have been changed since.</p>
              <idv-credential-rows [entries]="credentials()" />
              @if (d.next) {
                <p class="notice" data-testid="more">
                  These are the first {{ d.entries.length }} of {{ d.counts.matching }}.
                  <a routerLink="/credentials" [queryParams]="{ source: ref().source }">All the credentials of this source</a>
                </p>
              }
            }
            <idv-credential-coverage [page]="d" />
          } @else {
            <div class="alert" role="alert" data-testid="credentials-malformed">
              <strong>Unexpected response</strong>
              <p>The core answered in a form this console does not know, or that contradicts itself or the question. Conclude nothing from it.</p>
            </div>
          }
        } @else {
          <p data-testid="credentials-loading">Reading. It can take some seconds, and waits for its turn.</p>
        }
      </div>
    </section>
  `,
})
export class AccountCredentials {
  readonly ref = input.required<PrincipalRef>();
  /** Of this account: for another one, nothing was asked. */
  protected readonly asked = linkedSignal<PrincipalRef, boolean>({
    source: this.ref,
    computation: () => false,
  });
  protected readonly page = pageResource<CredentialPage>(() => (this.asked() ? credentialsRequest(NO_FILTER, null, this.ref()) : undefined));
  protected readonly reading = this.page.resource;
  protected readonly listing = computed(() => {
    const value: unknown = this.reading.hasValue() ? this.reading.value() : null;
    return isCredentialPage(value, NO_FILTER, FIRST, this.ref()) ? value : null;
  });
  protected readonly credentials = computed(() => (this.listing()?.entries ?? []) as Credential[]);
  protected readonly announcement = computed(() => {
    if (!this.asked() || this.page.error()) {
      return '';
    }
    const n = this.listing()?.counts.matching;
    return !this.reading.hasValue() ? 'Reading the credentials' : n === undefined ? '' : `${n} ${n === 1 ? 'credential' : 'credentials'} found`;
  });
  protected readonly whyNone = whyNoneText;
  private readonly results = viewChild.required<ElementRef<HTMLElement>>('results');

  protected read(): void {
    this.results().nativeElement.focus();
    if (this.asked()) {
      this.page.retry();
    } else {
      this.asked.set(true);
    }
  }
}
