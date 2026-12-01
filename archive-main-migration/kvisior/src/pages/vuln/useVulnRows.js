import { useMemo } from 'react';

const SYSTEM_NS = ['kube-system', 'kube-public', 'kube-node-lease', 'metallb-system', 'calico-system', 'cert-manager'];

export function useImageRows(clusterImages, results) {
  return useMemo(() => {
    return clusterImages
      .filter(img => {
        const r = img.ref || img.name || '';
        return !r.startsWith('sha256:') && !r.match(/^[0-9a-f]{64}$/);
      })
      .map(img => {
        const res = results.find(r => r.image === img.ref || r.name === img.name);
        return { ...img, summary: res?.summary || null, scanned: !!res, _res: res };
      })
      .sort((a, b) => (b.summary?.critical || 0) - (a.summary?.critical || 0));
  }, [clusterImages, results]);
}

export function useWorkloadRows(workloads, results) {
  return useMemo(() => {
    const resultByImage = {};
    results.forEach(r => {
      resultByImage[r.image] = r;
      resultByImage[r.name] = r;
    });
    return workloads
      .filter(w => !SYSTEM_NS.includes(w.metadata?.namespace))
      .map(w => {
        const allC = [...(w.spec?.template?.spec?.containers || []), ...(w.spec?.template?.spec?.initContainers || [])];
        const images = [...new Set(allC.map(c => c.image).filter(img => img && !img.startsWith('sha256:')))];
        const imageResults = images
          .map(img => resultByImage[img] || resultByImage[img.split(':')[0]] || null)
          .filter(Boolean);
        return {
          name: w.metadata?.name || '',
          ns: w.metadata?.namespace || '',
          kind: w._kind,
          images,
          imageResults,
          totalCVEs: imageResults.reduce((s, r) => s + (r.summary?.total || 0), 0),
        };
      })
      .sort((a, b) => b.totalCVEs - a.totalCVEs || a.name.localeCompare(b.name));
  }, [workloads, results]);
}

export function useNodeRows(sensorNodes, clusterImages, results, nodeStats) {
  return useMemo(() => {
    const nodeImages = {};
    results.forEach(r => {
      (r.nodes || []).forEach(n => {
        if (!nodeImages[n]) nodeImages[n] = [];
        nodeImages[n].push(r);
      });
    });
    clusterImages.forEach(img => {
      (img.nodes || []).forEach(n => {
        if (!nodeImages[n]) nodeImages[n] = [];
        const r = results.find(res => res.image === img.ref || res.name === img.name);
        if (r && !nodeImages[n].find(x => x.name === r.name)) nodeImages[n].push(r);
      });
    });
    const nodeList =
      sensorNodes.length > 0
        ? sensorNodes.map(n => n.metadata?.name).filter(Boolean)
        : Object.keys({ ...nodeImages, ...(nodeStats || {}) });
    return nodeList
      .map(name => {
        const imgs = nodeImages[name] || [];
        return {
          name,
          imageCount: imgs.length,
          total: imgs.reduce((s, r) => s + (r.summary?.total || 0), 0),
          events: nodeStats?.[name] || 0,
          imageResults: imgs,
        };
      })
      .sort((a, b) => b.total - a.total || b.events - a.events);
  }, [sensorNodes, clusterImages, results, nodeStats]);
}
