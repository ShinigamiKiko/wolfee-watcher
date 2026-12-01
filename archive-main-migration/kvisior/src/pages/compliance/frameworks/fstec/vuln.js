const VULN = [
  {
    id: 'fstec-10.1',
    fstecRef: '10.1',
    class: '6/5/4',
    cat: 'Vulnerabilities',
    title: '10.1 - Images are scanned for known vulnerabilities',
    fn(d) {
      const imgs = d.scan?.results || [];
      const scanned = imgs.filter(r => r.status === 'done');
      const total = Math.max(imgs.length, 1);
      return {
        passing: scanned.length,
        total,
        entities: imgs
          .filter(r => r.status !== 'done')
          .map(r => `${r.name}:${r.tag} (${r.status || 'unknown'})`)
          .filter(Boolean),
        fix: 'Every container image must be scanned regularly. Check that scanner-agent is running and can reach the registry.',
      };
    },
  },
  {
    id: 'fstec-10.2',
    fstecRef: '10.2',
    class: '5/4',
    cat: 'Vulnerabilities',
    title: '10.2 - No Critical vulnerabilities in images',
    fn(d) {
      const scanned = (d.scan?.results || []).filter(r => r.status === 'done');
      const total = Math.max(scanned.length, 1);
      const bad = scanned.filter(r => (r.summary?.critical || 0) > 0);
      return {
        passing: total - bad.length,
        total,
        entities: bad
          .map(r => {
            const bdu = r.cves?.find(c => c.severity === 'critical' && c.bduId)?.bduId;
            return `${r.name}:${r.tag} (${r.summary.critical} critical${bdu ? `, ${bdu}` : ''})`;
          })
          .filter(Boolean),
        fix: 'For protection classes 5 and 4 the container platform must refuse images with critical vulnerabilities. Update the base images.',
      };
    },
  },
  {
    id: 'fstec-10.3',
    fstecRef: '10.2',
    class: '5/4',
    cat: 'Vulnerabilities',
    title: '10.2 - No High vulnerabilities in images',
    fn(d) {
      const scanned = (d.scan?.results || []).filter(r => r.status === 'done');
      const total = Math.max(scanned.length, 1);
      const bad = scanned.filter(r => (r.summary?.high || 0) > 0);
      return {
        passing: total - bad.length,
        total,
        entities: bad.map(r => `${r.name}:${r.tag} (${r.summary.high} high)`).filter(Boolean),
        fix: 'Fix the high-severity vulnerabilities in the images (item 10.2).',
      };
    },
  },
  {
    id: 'fstec-10.5',
    fstecRef: '10 (freshness)',
    class: '6/5/4',
    cat: 'Vulnerabilities',
    title: '10 - Image scans are fresh (7 days or newer)',
    fn(d) {
      const scanned = (d.scan?.results || []).filter(r => r.status === 'done');
      if (scanned.length === 0) {
        return {
          passing: 0,
          total: 1,
          entities: ['No successfully scanned images'],
          fix: 'Run scanner-agent - without fresh scans item 10 is not met.',
        };
      }
      const cutoff = Date.now() - 7 * 24 * 60 * 60 * 1000;
      const stale = scanned.filter(r => {
        const t = r.scannedAt ? Date.parse(r.scannedAt) : 0;
        return !t || t < cutoff;
      });
      return {
        passing: scanned.length - stale.length,
        total: scanned.length,
        entities: stale.map(r => {
          const t = r.scannedAt ? Date.parse(r.scannedAt) : 0;
          const days = t ? Math.round((Date.now() - t) / 86400000) : '?';
          return `${r.name}:${r.tag} (last scanned ${days} d ago)`;
        }),
        fix: 'Schedule scans (scanner-agent /schedule) at least weekly, daily for classes 5 and 4.',
      };
    },
  },
  {
    id: 'fstec-10.4',
    fstecRef: '10',
    class: '6/5/4',
    cat: 'Vulnerabilities',
    title: 'FSTEC BDU coverage - vulnerabilities link to a BDU ID',
    fn(d) {
      const allCVEs = [];
      for (const r of d.scan?.results || []) for (const c of r.cves || []) allCVEs.push(c);
      if (allCVEs.length === 0) {
        return {
          passing: 1,
          total: 1,
          entities: [],
          fix: 'No scanned CVEs, so nothing to map to BDU. Run scanner-agent.',
        };
      }
      const withBDU = allCVEs.filter(c => c.bduId).length;
      const ok = withBDU > 0 ? 1 : 0;
      return {
        passing: ok,
        total: 1,
        entities:
          withBDU === 0
            ? [`None of the ${allCVEs.length} CVEs is mapped to BDU. Check the BDU enricher in scanner-agent.`]
            : [],
        fix: 'Make sure scanner-agent downloads the FSTEC BDU archive (bdu.fstec.ru) regularly. Missing mappings matter for regulator reporting.',
      };
    },
  },
];

export { VULN };
