import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import { AccessHandover } from './access-handover';
import { visible } from './access-text';
import { DIRECTORY_DOMAIN } from './directory-question';
import { IdentityQuestion } from './lists-prepare';

/**
 * From an identity that another page shows to the questions about it. Buttons and not links: a link could be opened in another tab, where
 * the form would be empty without a word.
 */
@Component({
  selector: 'idv-ask-about',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    @let q = question();
    <p class="hint">Opens the Access page with this identity in the form. Nothing is sent before you press Ask there.</p>
    <p class="related">
      <button type="button" data-testid="ask-reaches" (click)="handover.bring({ ask: 'reach', question: q })">{{ q.domain === directory ? 'Prepare: which groups it is in' : 'Prepare: what it reaches' }}<span class="visually-hidden">, {{ name() }}</span></button>&ngsp;
      @if (q.domain !== directory) {
        <button type="button" data-testid="ask-becomes" (click)="handover.bring({ ask: 'steps', question: q })">Prepare: whom it could become<span class="visually-hidden">, {{ name() }}</span></button>
      }
    </p>
  `,
})
export class AskAbout {
  readonly question = input.required<IdentityQuestion>();
  protected readonly handover = inject(AccessHandover);
  protected readonly directory = DIRECTORY_DOMAIN;
  protected readonly name = computed(() => {
    const { subject } = this.question();
    return visible(subject.kind === 'user' ? subject.name : subject.nativeId);
  });
}
