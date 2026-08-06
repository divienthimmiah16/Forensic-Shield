import { useState, useEffect } from 'react';
import { ExtensionSettings } from '../types';
import { StorageService, DEFAULT_SETTINGS } from '../services/storageService';

export function useStorage() {
  const [settings, setSettings] = useState<ExtensionSettings>(DEFAULT_SETTINGS);
  const [loading, setLoading] = useState<boolean>(true);

  useEffect(() => {
    StorageService.getSettings().then((res) => {
      setSettings(res);
      setLoading(false);
    });
  }, []);

  const updateSettings = async (newSettings: ExtensionSettings) => {
    setSettings(newSettings);
    await StorageService.saveSettings(newSettings);
  };

  return { settings, updateSettings, loading };
}
