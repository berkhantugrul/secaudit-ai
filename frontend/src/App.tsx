import { useEffect, useMemo, useRef, useState } from 'react';
import Box from '@mui/material/Box';
import CssBaseline from '@mui/material/CssBaseline';
import IconButton from '@mui/material/IconButton';
import Stack from '@mui/material/Stack';
import Tab from '@mui/material/Tab';
import Tabs from '@mui/material/Tabs';
import Tooltip from '@mui/material/Tooltip';
import Typography from '@mui/material/Typography';
import { ThemeProvider } from '@mui/material/styles';
import DarkModeOutlinedIcon from '@mui/icons-material/DarkModeOutlined';
import LightModeOutlinedIcon from '@mui/icons-material/LightModeOutlined';
import MenuIcon from '@mui/icons-material/Menu';
import { fetchHealth, fetchProviders } from './api/client';
import CodeAuditTab from './components/CodeAuditTab';
import GuardrailsTab from './components/GuardrailsTab';
import GuideTab from './components/GuideTab';
import Sidebar, { type HealthStatus } from './components/Sidebar';
import { t } from './i18n/translations';
import { createAppTheme, type ThemeMode } from './theme';
import type { HealthResponse, Language, LLMConfig, LLMProvider, ProviderMeta } from './types/api';

type WorkspaceTab = 'audit' | 'guardrails' | 'guide';

const FALLBACK_PROVIDERS: Record<Language, ProviderMeta[]> = {
  en: [
    {
      id: 'mock',
      label: 'Mock (Offline Demo / Benchmark)',
      default_model: 'mock-secaudit-v1',
      requires_api_key: false,
      supports_base_url: false,
    },
    {
      id: 'gemini',
      label: 'Google Gemini API',
      default_model: 'gemini-2.5-flash',
      requires_api_key: true,
      supports_base_url: false,
    },
    {
      id: 'openai',
      label: 'OpenAI API',
      default_model: 'gpt-4o-mini',
      requires_api_key: true,
      supports_base_url: true,
    },
    {
      id: 'ollama',
      label: 'Local Ollama Server',
      default_model: 'qwen2.5-coder:7b',
      requires_api_key: false,
      supports_base_url: true,
      default_base_url: 'http://localhost:11434',
    },
    {
      id: 'openai_compatible',
      label: 'OpenAI-Compatible (OpenRouter / Groq / vLLM)',
      default_model: 'gpt-4o-mini',
      requires_api_key: true,
      supports_base_url: true,
      default_base_url: 'https://openrouter.ai/api/v1',
    },
  ],
  tr: [
    {
      id: 'mock',
      label: 'Mock (Çevrimdışı Demo / Kıyaslama)',
      default_model: 'mock-secaudit-v1',
      requires_api_key: false,
      supports_base_url: false,
    },
    {
      id: 'gemini',
      label: 'Google Gemini API',
      default_model: 'gemini-2.5-flash',
      requires_api_key: true,
      supports_base_url: false,
    },
    {
      id: 'openai',
      label: 'OpenAI API',
      default_model: 'gpt-4o-mini',
      requires_api_key: true,
      supports_base_url: true,
    },
    {
      id: 'ollama',
      label: 'Yerel Ollama Sunucusu',
      default_model: 'qwen2.5-coder:7b',
      requires_api_key: false,
      supports_base_url: true,
      default_base_url: 'http://localhost:11434',
    },
    {
      id: 'openai_compatible',
      label: 'OpenAI Uyumlu (OpenRouter / Groq / vLLM)',
      default_model: 'gpt-4o-mini',
      requires_api_key: true,
      supports_base_url: true,
      default_base_url: 'https://openrouter.ai/api/v1',
    },
  ],
};

function sanitizeOptionalString(value?: string | null): string | null {
  if (!value) {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function App() {
  const [colorMode, setColorMode] = useState<ThemeMode>('dark');
  const [lang, setLang] = useState<Language>('en');
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('audit');
  const [mobileOpen, setMobileOpen] = useState(false);

  const [apiBaseUrl, setApiBaseUrl] = useState('');
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthStatus, setHealthStatus] = useState<HealthStatus>('checking');
  const [providers, setProviders] = useState<ProviderMeta[]>(FALLBACK_PROVIDERS.en);

  const [llmConfig, setLlmConfig] = useState<LLMConfig>({
    provider: 'mock',
    model: 'mock-secaudit-v1',
    api_key: '',
    base_url: '',
    temperature: 0.1,
  });

  // Memory-only API key store per provider so switching providers never leaks a key across vendors.
  const apiKeysByProviderRef = useRef<Partial<Record<LLMProvider, string>>>({});
  const isInitialHealthMountRef = useRef(true);

  const theme = useMemo(() => createAppTheme(colorMode), [colorMode]);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  // Poll /api/v1/health on mount and whenever apiBaseUrl changes.
  useEffect(() => {
    let active = true;
    let controller: AbortController | null = null;

    const runHealthCheck = async () => {
      controller?.abort();
      controller = new AbortController();
      try {
        const result = await fetchHealth(apiBaseUrl, controller.signal);
        if (!active) return;
        setHealth(result);
        setHealthStatus(result.status === 'ok' ? 'online' : 'offline');
      } catch (err) {
        if (!active || (err instanceof DOMException && err.name === 'AbortError')) {
          return;
        }
        setHealth(null);
        setHealthStatus('offline');
      }
    };

    const delayMs = isInitialHealthMountRef.current ? 0 : 350;
    isInitialHealthMountRef.current = false;
    setHealthStatus('checking');

    const debounceTimer = window.setTimeout(() => {
      void runHealthCheck();
    }, delayMs);

    const pollInterval = window.setInterval(() => {
      void runHealthCheck();
    }, 30000);

    return () => {
      active = false;
      window.clearTimeout(debounceTimer);
      window.clearInterval(pollInterval);
      controller?.abort();
    };
  }, [apiBaseUrl]);

  // Fetch provider metadata when language or apiBaseUrl changes (graceful local fallback).
  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    setProviders((prev) => (prev.length > 0 ? prev : FALLBACK_PROVIDERS[lang]));

    fetchProviders(lang, apiBaseUrl, controller.signal)
      .then((list) => {
        if (active && Array.isArray(list) && list.length > 0) {
          setProviders(list);
        }
      })
      .catch((err) => {
        if (!active || (err instanceof DOMException && err.name === 'AbortError')) {
          return;
        }
        setProviders(FALLBACK_PROVIDERS[lang]);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [lang, apiBaseUrl]);

  const handleProviderChange = (nextProvider: LLMProvider) => {
    const nextMeta =
      providers.find((item) => item.id === nextProvider) ??
      FALLBACK_PROVIDERS[lang].find((item) => item.id === nextProvider);

    setLlmConfig((prev) => ({
      ...prev,
      provider: nextProvider,
      model: nextMeta?.default_model ?? '',
      api_key: nextMeta?.requires_api_key ? (apiKeysByProviderRef.current[nextProvider] ?? '') : '',
      base_url: nextMeta?.supports_base_url ? (nextMeta.default_base_url ?? '') : '',
    }));
  };

  const handleLlmConfigPatch = (patch: Partial<LLMConfig>) => {
    setLlmConfig((prev) => {
      const updated = { ...prev, ...patch };
      if (patch.api_key !== undefined) {
        apiKeysByProviderRef.current[prev.provider] = patch.api_key ?? '';
      }
      return updated;
    });
  };

  const activeProviderMeta = useMemo(
    () => providers.find((item) => item.id === llmConfig.provider),
    [providers, llmConfig.provider],
  );

  const normalizedLlmConfig = useMemo<LLMConfig>(() => {
    const requiresApiKey = activeProviderMeta?.requires_api_key ?? false;
    const supportsBaseUrl = activeProviderMeta?.supports_base_url ?? false;
    return {
      provider: llmConfig.provider,
      model: sanitizeOptionalString(llmConfig.model),
      api_key: requiresApiKey ? sanitizeOptionalString(llmConfig.api_key) : null,
      base_url: supportsBaseUrl ? sanitizeOptionalString(llmConfig.base_url) : null,
      temperature: llmConfig.temperature ?? 0.1,
    };
  }, [llmConfig, activeProviderMeta]);

  const toggleColorMode = () => {
    setColorMode((prev) => (prev === 'light' ? 'dark' : 'light'));
  };

  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <Box sx={{ display: 'flex', minHeight: '100vh', bgcolor: 'background.default' }}>
        <Sidebar
          lang={lang}
          onLangChange={setLang}
          providers={providers}
          llmConfig={llmConfig}
          onProviderChange={handleProviderChange}
          onLlmConfigPatch={handleLlmConfigPatch}
          apiBaseUrl={apiBaseUrl}
          onApiBaseUrlChange={setApiBaseUrl}
          health={health}
          healthStatus={healthStatus}
          mobileOpen={mobileOpen}
          onMobileClose={() => setMobileOpen(false)}
        />

        <Box
          component="main"
          sx={{
            flexGrow: 1,
            minWidth: 0,
            display: 'flex',
            flexDirection: 'column',
          }}
        >
          {/* Minimalist top bar with centered Tabs and Light/Dark toggle */}
          <Box
            component="header"
            sx={{
              position: 'sticky',
              top: 0,
              zIndex: (muiTheme) => muiTheme.zIndex.appBar,
              bgcolor: 'background.paper',
              borderBottom: 1,
              borderColor: 'divider',
            }}
          >
            <Box
              sx={{
                maxWidth: 880,
                mx: 'auto',
                width: '100%',
                px: { xs: 2, sm: 3 },
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 1.5,
                minHeight: 52,
              }}
            >
              <Stack
                direction="row"
                alignItems="center"
                spacing={0.75}
                sx={{ minWidth: 0, flexGrow: 1 }}
              >
                <Tooltip title={t(lang, 'openSidebarTooltip')}>
                  <IconButton
                    size="small"
                    edge="start"
                    onClick={() => setMobileOpen(true)}
                    aria-label={t(lang, 'openSidebarTooltip')}
                    sx={{ display: { xs: 'inline-flex', md: 'none' }, mr: 0.25 }}
                  >
                    <MenuIcon fontSize="small" />
                  </IconButton>
                </Tooltip>

                <Typography
                  variant="subtitle2"
                  sx={{
                    display: { xs: 'block', sm: 'none' },
                    mr: 1,
                    whiteSpace: 'nowrap',
                  }}
                >
                  {t(lang, 'appTitle')}
                </Typography>

                <Tabs
                  value={activeTab}
                  onChange={(_event, next: WorkspaceTab) => setActiveTab(next)}
                  variant="scrollable"
                  scrollButtons="auto"
                  aria-label="Workspace tabs"
                  sx={{
                    minHeight: 52,
                    '& .MuiTab-root': {
                      minHeight: 52,
                      px: { xs: 1.25, sm: 2 },
                      fontSize: '0.88rem',
                    },
                  }}
                >
                  <Tab value="audit" label={t(lang, 'tabAudit')} id="tab-audit" />
                  <Tab value="guardrails" label={t(lang, 'tabGuardrails')} id="tab-guardrails" />
                  <Tab value="guide" label={t(lang, 'tabGuide')} id="tab-guide" />
                </Tabs>
              </Stack>

              <Tooltip
                title={
                  colorMode === 'light'
                    ? t(lang, 'darkModeTooltip')
                    : t(lang, 'lightModeTooltip')
                }
              >
                <IconButton
                  size="small"
                  onClick={toggleColorMode}
                  aria-label={
                    colorMode === 'light'
                      ? t(lang, 'darkModeTooltip')
                      : t(lang, 'lightModeTooltip')
                  }
                  sx={{
                    border: 1,
                    borderColor: 'divider',
                    borderRadius: 1.5,
                    flexShrink: 0,
                  }}
                >
                  {colorMode === 'light' ? (
                    <DarkModeOutlinedIcon fontSize="small" />
                  ) : (
                    <LightModeOutlinedIcon fontSize="small" />
                  )}
                </IconButton>
              </Tooltip>
            </Box>
          </Box>

          {/* Centered minimalist workspace container */}
          <Box
            sx={{
              maxWidth: 880,
              mx: 'auto',
              width: '100%',
              px: { xs: 2, sm: 3 },
              py: { xs: 2.5, sm: 3.5 },
              flexGrow: 1,
            }}
          >
            <Box
              role="tabpanel"
              aria-labelledby="tab-audit"
              hidden={activeTab !== 'audit'}
              sx={{ display: activeTab === 'audit' ? 'block' : 'none' }}
            >
              <CodeAuditTab
                lang={lang}
                llmConfig={normalizedLlmConfig}
                apiBaseUrl={apiBaseUrl}
              />
            </Box>

            <Box
              role="tabpanel"
              aria-labelledby="tab-guardrails"
              hidden={activeTab !== 'guardrails'}
              sx={{ display: activeTab === 'guardrails' ? 'block' : 'none' }}
            >
              <GuardrailsTab
                lang={lang}
                llmConfig={normalizedLlmConfig}
                apiBaseUrl={apiBaseUrl}
              />
            </Box>

            <Box
              role="tabpanel"
              aria-labelledby="tab-guide"
              hidden={activeTab !== 'guide'}
              sx={{ display: activeTab === 'guide' ? 'block' : 'none' }}
            >
              <GuideTab lang={lang} />
            </Box>
          </Box>
        </Box>
      </Box>
    </ThemeProvider>
  );
}

export default App;
