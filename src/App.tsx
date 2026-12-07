import React from 'react';
import { LabLeaseGuard } from '@c2pig/lab-shell';
import { DevsecopsPage } from './pages/DevsecopsPage.tsx';

export default function App(): React.ReactElement {
  return (
    <LabLeaseGuard labSlug="devsecops-supply-chain" labTitle="Cloud-Native DevSecOps & Continuous GRC">
      <DevsecopsPage />
    </LabLeaseGuard>
  );
}
