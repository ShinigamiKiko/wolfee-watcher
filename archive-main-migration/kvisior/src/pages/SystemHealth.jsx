import { useState } from 'react';
import { Tabs } from '../components/ui';
import { PageHeader } from '../components/kit';
import { ComponentsTab } from './systemhealth/ComponentsTab';
import { StatsTab } from './systemhealth/StatsTab';
import { KafkaTab } from './systemhealth/KafkaTab';
import '../styles/systemhealth.scss';

const TABS = [
  { id: 'components', label: 'Components' },
  { id: 'stats', label: 'Stats' },
  { id: 'kafka', label: 'Kafka' },
];

export function SystemHealth() {
  const [tab, setTab] = useState('components');

  return (
    <div className="page active" id="page-syshealth">
      <PageHeader
        title="System Health"
        subtitle="Platform component health, K8s metrics and Kafka internals"
        actions={<span className="live-dot">Live</span>}
      />

      <Tabs tabs={TABS} active={tab} onSwitch={setTab} />

      {tab === 'components' && <ComponentsTab />}
      {tab === 'stats' && <StatsTab />}
      {tab === 'kafka' && <KafkaTab />}
    </div>
  );
}
