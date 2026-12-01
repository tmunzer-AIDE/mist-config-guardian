import { HttpClient, HttpErrorResponse, HttpParams } from '@angular/common/http';
import { inject, Injectable } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { orgPath } from './api';
import { OutageDetail, OutagePage } from './outage.model';
import { TimeRange } from './time-context.service';

/** The changes the outage detection flagged, as the Rust backend reports them. */
@Injectable({ providedIn: 'root' })
export class OutageService {
  private readonly http = inject(HttpClient);

  /**
   * Every change flagged likely or possibly in the window, ongoing or
   * recovered, newest first. One page of 200 covers any realistic window.
   */
  attention(organizationId: string, range: TimeRange): Promise<OutagePage> {
    const params = new HttpParams().set('range', range).set('grade', 'attention').set('limit', 200);
    return firstValueFrom(
      this.http.get<OutagePage>(orgPath(organizationId, '/outages'), { params }),
    );
  }

  /** One change's verdict at each site, or null when the detection never evaluated it. */
  async detail(organizationId: string, changeGroupId: string): Promise<OutageDetail | null> {
    try {
      return await firstValueFrom(
        this.http.get<OutageDetail>(orgPath(organizationId, `/outages/${changeGroupId}`)),
      );
    } catch (error) {
      if (error instanceof HttpErrorResponse && error.status === 404) return null;
      throw error;
    }
  }
}
