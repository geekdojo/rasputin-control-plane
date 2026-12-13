'use client';

// /settings holds no page of its own: Profile moved to /profile
// (geekdojo/geekdojo-brain#319), so a bookmark, the side nav's Settings link
// and an upgraded browser's old landing go on to the first tab everyone with
// view may open. Without view the shell renders NoAccess here instead, and
// this never mounts.

import { useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { settingsHref } from '../../../components/settings/routes';

export default function SettingsPage() {
  const router = useRouter();
  useEffect(() => {
    router.replace(settingsHref('cluster'));
  }, [router]);
  return null;
}
