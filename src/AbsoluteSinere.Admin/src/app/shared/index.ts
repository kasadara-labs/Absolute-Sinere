import { NgTemplateOutlet } from '@angular/common';
import { ReactiveFormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { DateTimePipe, DurationPipe, IsoUtcPipe, RelativeTimePipe } from '../core/format';
import { DataTable, RowsDef } from './data-table';
import { Icon } from './icon';
import { Typeahead } from './typeahead';
import { AsyncState, CopyButton, CopyField, Drawer, ErrorState, Field, FieldControl, FormErrors, PageHeader, Pager, SecretReveal, StatusBadge, Tabs } from './ui';

/** Common building blocks imported by feature pages. */
export const SHARED = [
  NgTemplateOutlet, RouterLink, ReactiveFormsModule, Icon, PageHeader, StatusBadge, CopyButton, CopyField, ErrorState, AsyncState, Field, FieldControl,
  FormErrors, Tabs, SecretReveal, Pager, Drawer, DataTable, RowsDef, Typeahead, DateTimePipe, RelativeTimePipe, IsoUtcPipe, DurationPipe,
] as const;

export type { Column } from './data-table';
export type { TabDef } from './ui';
export type { TypeaheadOption } from './typeahead';
