import { useState, useEffect, useSyncExternalStore } from 'react';
import { aresStore, type ActionResult } from './aresStore';
import type { AresState } from '../types/ares';

export function useAresState(): AresState {
  return useSyncExternalStore(
    (callback) => aresStore.subscribe(callback),
    () => aresStore.getState()
  );
}

export function useAresActions() {
  const [toast, setToast] = useState<{ message: string; success: boolean } | null>(null);

  useEffect(() => {
    if (!toast) return;
    const timer = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(timer);
  }, [toast]);

  const handleResult = (res: ActionResult) => {
    setToast({ message: res.message, success: res.success });
    return res;
  };

  return {
    toast,
    clearToast: () => setToast(null),
    setTheme: (theme: 'dark' | 'light') => aresStore.setTheme(theme),
    approveAction: (recordId: string) => handleResult(aresStore.approveAction(recordId)),
    rejectAction: (recordId: string) => handleResult(aresStore.rejectAction(recordId)),
    rollbackIncident: (incidentId: string) => handleResult(aresStore.rollbackIncident(incidentId)),
    markFalsePositive: (incidentId: string, note?: string) => handleResult(aresStore.markFalsePositive(incidentId, note)),
    exportReport: (incidentId: string) => handleResult(aresStore.exportReport(incidentId)),
    exportAllReports: () => handleResult(aresStore.exportAllReports()),
    simulateIncomingAlert: () => handleResult(aresStore.simulateIncomingAlert()),
    markAlertsSeen: () => aresStore.markAlertsSeen()
  };
}
