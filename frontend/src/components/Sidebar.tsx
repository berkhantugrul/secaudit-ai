import { useState, type MouseEvent } from 'react';
import Accordion from '@mui/material/Accordion';
import AccordionDetails from '@mui/material/AccordionDetails';
import AccordionSummary from '@mui/material/AccordionSummary';
import Box from '@mui/material/Box';
import Chip from '@mui/material/Chip';
import Divider from '@mui/material/Divider';
import Drawer from '@mui/material/Drawer';
import FormControl from '@mui/material/FormControl';
import IconButton from '@mui/material/IconButton';
import InputAdornment from '@mui/material/InputAdornment';
import InputLabel from '@mui/material/InputLabel';
import MenuItem from '@mui/material/MenuItem';
import Select, { type SelectChangeEvent } from '@mui/material/Select';
import Slider from '@mui/material/Slider';
import Stack from '@mui/material/Stack';
import TextField from '@mui/material/TextField';
import ToggleButton from '@mui/material/ToggleButton';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import Typography from '@mui/material/Typography';
import { alpha } from '@mui/material/styles';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import TuneOutlinedIcon from '@mui/icons-material/TuneOutlined';
import VisibilityOffOutlinedIcon from '@mui/icons-material/VisibilityOffOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import { t } from '../i18n/translations';
import type { HealthResponse, Language, LLMConfig, LLMProvider, ProviderMeta } from '../types/api';

export const SIDEBAR_WIDTH = 280;

export type HealthStatus = 'checking' | 'online' | 'offline';

export interface SidebarProps {
  lang: Language;
  onLangChange: (lang: Language) => void;
  providers: ProviderMeta[];
  llmConfig: LLMConfig;
  onProviderChange: (provider: LLMProvider) => void;
  onLlmConfigPatch: (patch: Partial<LLMConfig>) => void;
  apiBaseUrl: string;
  onApiBaseUrlChange: (url: string) => void;
  health: HealthResponse | null;
  healthStatus: HealthStatus;
  mobileOpen: boolean;
  onMobileClose: () => void;
}

export function Sidebar({
  lang,
  onLangChange,
  providers,
  llmConfig,
  onProviderChange,
  onLlmConfigPatch,
  apiBaseUrl,
  onApiBaseUrlChange,
  health,
  healthStatus,
  mobileOpen,
  onMobileClose,
}: SidebarProps) {
  const [showApiKey, setShowApiKey] = useState(false);

  const activeProviderMeta = providers.find((item) => item.id === llmConfig.provider);
  const requiresApiKey = activeProviderMeta?.requires_api_key ?? false;
  const supportsBaseUrl = activeProviderMeta?.supports_base_url ?? false;

  const handleLangToggle = (_event: MouseEvent<HTMLElement>, next: Language | null) => {
    if (next) {
      onLangChange(next);
    }
  };

  const handleProviderSelect = (event: SelectChangeEvent<LLMProvider>) => {
    onProviderChange(event.target.value as LLMProvider);
    setShowApiKey(false);
  };

  const statusDotColor =
    healthStatus === 'online'
      ? 'success.main'
      : healthStatus === 'offline'
        ? 'error.main'
        : 'warning.main';

  const statusLabel =
    healthStatus === 'online'
      ? t(lang, 'statusApiOnline')
      : healthStatus === 'offline'
        ? t(lang, 'statusApiOffline')
        : t(lang, 'statusChecking');

  const drawerContent = (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        height: '100%',
        overflowY: 'auto',
        px: 2.25,
        py: 2.25,
      }}
    >
      {/* Brand header + live health indicator */}
      <Stack spacing={1.25} sx={{ mb: 2 }}>
        <Stack direction="row" alignItems="center" spacing={1.1}>
          <Box
            sx={(theme) => ({
              width: 32,
              height: 32,
              borderRadius: 1.5,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              bgcolor: alpha(theme.palette.primary.main, theme.palette.mode === 'dark' ? 0.18 : 0.1),
              color: 'primary.main',
              flexShrink: 0,
            })}
          >
            <ShieldOutlinedIcon sx={{ fontSize: 19 }} />
          </Box>
          <Box sx={{ minWidth: 0 }}>
            <Typography
              variant="subtitle1"
              sx={{ fontSize: '0.98rem', lineHeight: 1.2, letterSpacing: '-0.015em' }}
            >
              {t(lang, 'appTitle')}
            </Typography>
            <Stack direction="row" alignItems="center" spacing={0.75} sx={{ mt: 0.35 }}>
              <Box
                component="span"
                sx={{
                  width: 7,
                  height: 7,
                  borderRadius: '50%',
                  bgcolor: statusDotColor,
                  flexShrink: 0,
                }}
              />
              <Typography variant="caption" color="text.secondary" sx={{ lineHeight: 1.2 }}>
                {statusLabel}
              </Typography>
            </Stack>
          </Box>
        </Stack>

        {health?.opa_engine_mode && (
          <Box>
            <Chip
              size="small"
              variant="outlined"
              label={t(lang, 'opaEngineBadge', { mode: health.opa_engine_mode })}
              sx={{
                fontSize: '0.7rem',
                height: 22,
                color: 'text.secondary',
                borderColor: 'divider',
              }}
            />
          </Box>
        )}
      </Stack>

      <Divider sx={{ mb: 2 }} />

      {/* Compact EN | TR language switcher */}
      <Box sx={{ mb: 2.25 }}>
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ display: 'block', mb: 0.75, fontWeight: 500 }}
        >
          {t(lang, 'languageLabel')}
        </Typography>
        <ToggleButtonGroup
          value={lang}
          exclusive
          onChange={handleLangToggle}
          size="small"
          fullWidth
          aria-label={t(lang, 'languageLabel')}
        >
          <ToggleButton value="en" sx={{ py: 0.45, fontSize: '0.78rem' }}>
            EN
          </ToggleButton>
          <ToggleButton value="tr" sx={{ py: 0.45, fontSize: '0.78rem' }}>
            TR
          </ToggleButton>
        </ToggleButtonGroup>
      </Box>

      {/* Essential LLM configuration */}
      <Stack spacing={1.75} sx={{ mb: 2 }}>
        <FormControl fullWidth size="small">
          <InputLabel id="sidebar-provider-label">{t(lang, 'providerLabel')}</InputLabel>
          <Select<LLMProvider>
            labelId="sidebar-provider-label"
            id="sidebar-provider-select"
            value={llmConfig.provider}
            label={t(lang, 'providerLabel')}
            onChange={handleProviderSelect}
          >
            {providers.map((item) => (
              <MenuItem key={item.id} value={item.id} sx={{ fontSize: '0.85rem' }}>
                {item.label}
              </MenuItem>
            ))}
          </Select>
        </FormControl>

        <TextField
          fullWidth
          size="small"
          name="secaudit_llm_model"
          autoComplete="off"
          label={t(lang, 'modelLabel')}
          value={llmConfig.model ?? ''}
          onChange={(e) => onLlmConfigPatch({ model: e.target.value })}
          placeholder={activeProviderMeta?.default_model ?? ''}
          slotProps={{
            htmlInput: {
              autoComplete: 'off',
              'data-lpignore': 'true',
              'data-form-type': 'other',
            },
          }}
        />

        {requiresApiKey && (
          <TextField
            fullWidth
            size="small"
            name="secaudit_llm_secret"
            label={t(lang, 'apiKeyLabel')}
            type={showApiKey ? 'text' : 'password'}
            value={llmConfig.api_key ?? ''}
            onChange={(e) => onLlmConfigPatch({ api_key: e.target.value })}
            placeholder={t(lang, 'apiKeyPlaceholder')}
            helperText={t(lang, 'apiKeyHelp')}
            autoComplete="new-password"
            slotProps={{
              htmlInput: {
                autoComplete: 'new-password',
                'data-lpignore': 'true',
                'data-form-type': 'other',
              },
              input: {
                endAdornment: (
                  <InputAdornment position="end">
                    <IconButton
                      size="small"
                      edge="end"
                      onClick={() => setShowApiKey((prev) => !prev)}
                      aria-label={showApiKey ? t(lang, 'hideApiKey') : t(lang, 'showApiKey')}
                    >
                      {showApiKey ? (
                        <VisibilityOffOutlinedIcon fontSize="small" />
                      ) : (
                        <VisibilityOutlinedIcon fontSize="small" />
                      )}
                    </IconButton>
                  </InputAdornment>
                ),
              },
              formHelperText: {
                sx: { mx: 0, fontSize: '0.7rem', lineHeight: 1.35 },
              },
            }}
          />
        )}
      </Stack>

      {/* Collapsed Advanced Settings Accordion */}
      <Accordion defaultExpanded={false} sx={{ bgcolor: 'transparent' }}>
        <AccordionSummary
          expandIcon={<ExpandMoreIcon fontSize="small" />}
          aria-controls="advanced-settings-content"
          id="advanced-settings-header"
          sx={{
            px: 1.5,
            minHeight: 40,
            '& .MuiAccordionSummary-content': {
              my: 0.75,
              alignItems: 'center',
              gap: 0.9,
            },
          }}
        >
          <TuneOutlinedIcon sx={{ fontSize: 16, color: 'text.secondary' }} />
          <Typography variant="body2" sx={{ fontSize: '0.82rem', fontWeight: 500 }}>
            {t(lang, 'advancedSettings')}
          </Typography>
        </AccordionSummary>

        <AccordionDetails sx={{ px: 1.5, pt: 0.5, pb: 1.75 }}>
          <Stack spacing={2}>
            <Box>
              <Stack direction="row" justifyContent="space-between" alignItems="center" sx={{ mb: 0.25 }}>
                <Typography variant="caption" color="text.secondary" sx={{ fontWeight: 500 }}>
                  {t(lang, 'temperatureLabel')}
                </Typography>
                <Typography variant="caption" color="text.primary" sx={{ fontWeight: 600 }}>
                  {(llmConfig.temperature ?? 0.1).toFixed(2)}
                </Typography>
              </Stack>
              <Slider
                size="small"
                min={0}
                max={1}
                step={0.05}
                value={llmConfig.temperature ?? 0.1}
                onChange={(_event, value) => {
                  const next = Array.isArray(value) ? value[0] : value;
                  onLlmConfigPatch({ temperature: next });
                }}
                valueLabelDisplay="auto"
                aria-label={t(lang, 'temperatureLabel')}
              />
            </Box>

            {supportsBaseUrl && (
              <TextField
                fullWidth
                size="small"
                autoComplete="off"
                label={t(lang, 'baseUrlLabel')}
                value={llmConfig.base_url ?? ''}
                onChange={(e) => onLlmConfigPatch({ base_url: e.target.value })}
                placeholder={activeProviderMeta?.default_base_url ?? t(lang, 'baseUrlPlaceholder')}
              />
            )}

            <TextField
              fullWidth
              size="small"
              autoComplete="off"
              label={t(lang, 'apiBaseUrlLabel')}
              value={apiBaseUrl}
              onChange={(e) => onApiBaseUrlChange(e.target.value)}
              placeholder={t(lang, 'apiBaseUrlPlaceholder')}
              helperText={t(lang, 'apiBaseUrlHelp')}
              slotProps={{
                formHelperText: {
                  sx: { mx: 0, fontSize: '0.7rem', lineHeight: 1.35 },
                },
              }}
            />
          </Stack>
        </AccordionDetails>
      </Accordion>
    </Box>
  );

  return (
    <Box
      component="nav"
      sx={{ width: { md: SIDEBAR_WIDTH }, flexShrink: { md: 0 } }}
      aria-label="Settings"
    >
      {/* Mobile temporary Drawer */}
      <Drawer
        variant="temporary"
        open={mobileOpen}
        onClose={onMobileClose}
        ModalProps={{ keepMounted: true }}
        sx={{
          display: { xs: 'block', md: 'none' },
          '& .MuiDrawer-paper': {
            boxSizing: 'border-box',
            width: SIDEBAR_WIDTH,
          },
        }}
      >
        {drawerContent}
      </Drawer>

      {/* Desktop permanent Drawer */}
      <Drawer
        variant="permanent"
        open
        sx={{
          display: { xs: 'none', md: 'block' },
          '& .MuiDrawer-paper': {
            boxSizing: 'border-box',
            width: SIDEBAR_WIDTH,
          },
        }}
      >
        {drawerContent}
      </Drawer>
    </Box>
  );
}

export default Sidebar;
