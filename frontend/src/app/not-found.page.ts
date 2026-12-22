import { ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';

@Component({
  selector: 'idv-not-found-page',
  imports: [RouterLink],
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <h2>Page not found</h2>
    <p data-testid="not-found">This console has no such page. <a [routerLink]="['/overview']">Go to the overview</a>.</p>
  `,
})
export class NotFoundPage {}
