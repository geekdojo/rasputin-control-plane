'use client';

// Settings → PROFILE (/settings). Passkeys are not here: they are managed at
// the sign-in page's "Your account" (geekdojo/geekdojo-brain#319).

import { PageBody } from '../../../components/kit';
import { PreUpdateSignIn } from '../../../components/profile/PreUpdateSignIn';
import { AppearanceSection } from '../../../components/settings/AppearanceSection';

export default function SettingsPage() {
  return (
    <PageBody>
      <PreUpdateSignIn />
      <AppearanceSection />
    </PageBody>
  );
}
