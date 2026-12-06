// The Updates page's handling of one per-node update event.
//
// A `waiting` event (geekdojo/geekdojo-brain#1008) says why a control
// plane's commit of its own update still waits, and how many minutes so far.
// It is progress, not an outcome: it refreshes the History table, whose row
// carries the same note, and stays out of the "recent" feed, which would
// otherwise fill with one line a minute. Every other change goes to both.

import type { UpdateChangeEvent } from './types';

export interface UpdateEventSinks {
  addRecent: (ev: UpdateChangeEvent) => void;
  refetchHistory: () => void;
}

export function handleUpdateEvent(ev: UpdateChangeEvent, sinks: UpdateEventSinks): void {
  if (ev.change !== 'waiting') sinks.addRecent(ev);
  sinks.refetchHistory();
}
