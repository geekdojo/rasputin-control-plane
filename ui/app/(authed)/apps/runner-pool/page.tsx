'use client';

import { Suspense } from 'react';
import { useSearchParams } from 'next/navigation';
import { RunnerPoolPage } from '../../../../components/runner-pool/RunnerPoolPage';

// /apps/runner-pool?id=<app> (geekdojo/geekdojo-brain#1233): a runner pool's
// page. The static export has no dynamic segment, so the app arrives in the
// query, which useSearchParams reads under Suspense.

function Pool() {
  const id = useSearchParams().get('id') ?? '';
  return <RunnerPoolPage appId={id} />;
}

export default function RunnerPoolRoute() {
  return (
    <Suspense fallback={null}>
      <Pool />
    </Suspense>
  );
}
