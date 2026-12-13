import { useEffect, useRef, useState } from 'react';
import Accordion from '@mui/material/Accordion';
import AccordionDetails from '@mui/material/AccordionDetails';
import AccordionSummary from '@mui/material/AccordionSummary';
import Alert from '@mui/material/Alert';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Chip from '@mui/material/Chip';
import CircularProgress from '@mui/material/CircularProgress';
import FormControl from '@mui/material/FormControl';
import FormControlLabel from '@mui/material/FormControlLabel';
import IconButton from '@mui/material/IconButton';
import InputAdornment from '@mui/material/InputAdornment';
import InputLabel from '@mui/material/InputLabel';
import MenuItem from '@mui/material/MenuItem';
import Paper from '@mui/material/Paper';
import Select, { type SelectChangeEvent } from '@mui/material/Select';
import Stack from '@mui/material/Stack';
import Switch from '@mui/material/Switch';
import TextField from '@mui/material/TextField';
import Typography from '@mui/material/Typography';
import { alpha } from '@mui/material/styles';
import DeleteOutlineRoundedIcon from '@mui/icons-material/DeleteOutlineRounded';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import SendRoundedIcon from '@mui/icons-material/SendRounded';
import ShieldOutlinedIcon from '@mui/icons-material/ShieldOutlined';
import VisibilityOffOutlinedIcon from '@mui/icons-material/VisibilityOffOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import { ApiError, fetchGuardrailPresets, runGuardrailChat } from '../api/client';
import {
  GUARDRAIL_ACTION_LABELS,
  GUARDRAIL_ENGINE_LABELS,
  t,
} from '../i18n/translations';
import { MONO_FONT_FAMILY } from '../theme';
import type {
  GuardrailAction,
  GuardrailChatResponse,
  GuardrailEngine,
  GuardrailPreset,
  Language,
  LLMConfig,
} from '../types/api';

interface UserChatMessage {
  id: string;
  role: 'user';
  text: string;
}

interface AssistantChatMessage {
  id: string;
  role: 'assistant';
  response: GuardrailChatResponse;
}

type ChatEntry = UserChatMessage | AssistantChatMessage;

export interface GuardrailsTabProps {
  lang: Language;
  apiBaseUrl: string;
  llmConfig: LLMConfig;
}

const GUARDRAIL_ENGINES: GuardrailEngine[] = [
  'local_oss',
  'llm_semantic',
  'ollama_guard',
  'http_webhook',
];

function actionChipColor(action: GuardrailAction): 'success' | 'warning' | 'error' {
  if (action === 'ALLOW') return 'success';
  if (action === 'WARN') return 'warning';
  return 'error';
}

export default function GuardrailsTab({ lang, apiBaseUrl, llmConfig }: GuardrailsTabProps) {
  const [engine, setEngine] = useState<GuardrailEngine>('local_oss');
  const [externalUrl, setExternalUrl] = useState('');
  const [guardModel, setGuardModel] = useState('llama-guard3');
  const [externalApiKey, setExternalApiKey] = useState('');
  const [showExtKey, setShowExtKey] = useState(false);
  const [redactPii, setRedactPii] = useState(true);

  const [presets, setPresets] = useState<GuardrailPreset[]>([]);
  const [messages, setMessages] = useState<ChatEntry[]>([]);
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [errorText, setErrorText] = useState<string | null>(null);

  const scrollEndRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    fetchGuardrailPresets(lang, apiBaseUrl, controller.signal)
      .then((list) => setPresets(list))
      .catch(() => {
        // Keep existing presets if API is temporarily unavailable
      });
    return () => controller.abort();
  }, [lang, apiBaseUrl]);

  useEffect(() => {
    scrollEndRef.current?.scrollIntoView({ behavior: 'smooth', block: 'end' });
  }, [messages, sending]);

  const needsExternalUrl = engine === 'ollama_guard' || engine === 'http_webhook';

  const handleEngineChange = (event: SelectChangeEvent<GuardrailEngine>) => {
    const next = event.target.value as GuardrailEngine;
    setEngine(next);
    if (next === 'ollama_guard' && !externalUrl) {
      setExternalUrl('http://localhost:11434');
    }
  };

  const sendPrompt = async (promptText: string) => {
    const trimmed = promptText.trim();
    if (!trimmed || sending) return;

    setErrorText(null);
    const userMsg: UserChatMessage = {
      id: `user-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      role: 'user',
      text: trimmed,
    };
    setMessages((prev) => [...prev, userMsg]);
    setDraft('');
    setSending(true);

    try {
      const response = await runGuardrailChat(
        {
          prompt: trimmed,
          language: lang,
          llm_config: llmConfig,
          guardrail_config: {
            engine,
            external_url: needsExternalUrl && externalUrl.trim() ? externalUrl.trim() : null,
            guard_model: engine === 'ollama_guard' && guardModel.trim() ? guardModel.trim() : null,
            external_api_key:
              engine === 'http_webhook' && externalApiKey.trim() ? externalApiKey.trim() : null,
            redact_pii: redactPii,
          },
        },
        apiBaseUrl,
      );

      const assistantMsg: AssistantChatMessage = {
        id: `asst-${response.request_id || Date.now()}`,
        role: 'assistant',
        response,
      };
      setMessages((prev) => [...prev, assistantMsg]);
    } catch (err) {
      if (err instanceof ApiError) {
        setErrorText(
          err.code === 'NETWORK_ERROR'
            ? t(lang, 'errNetwork')
            : t(lang, 'errGuardrailFailed', { reason: err.reason }),
        );
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        setErrorText(t(lang, 'errGuardrailFailed', { reason: msg }));
      }
    } finally {
      setSending(false);
    }
  };

  const handleKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault();
      void sendPrompt(draft);
    }
  };

  return (
    <Stack spacing={2.5}>
      {/* Compact Guardrail Engine & Controls Bar */}
      <Paper variant="outlined" sx={{ p: 2 }}>
        <Stack spacing={1.75}>
          <Stack
            direction={{ xs: 'column', sm: 'row' }}
            spacing={1.5}
            alignItems={{ xs: 'stretch', sm: 'center' }}
          >
            <FormControl size="small" sx={{ flex: 1, minWidth: 220 }}>
              <InputLabel id="guardrail-engine-label">{t(lang, 'grEngineLabel')}</InputLabel>
              <Select<GuardrailEngine>
                labelId="guardrail-engine-label"
                value={engine}
                label={t(lang, 'grEngineLabel')}
                onChange={handleEngineChange}
              >
                {GUARDRAIL_ENGINES.map((id) => (
                  <MenuItem key={id} value={id}>
                    {GUARDRAIL_ENGINE_LABELS[lang][id]}
                  </MenuItem>
                ))}
              </Select>
            </FormControl>

            <FormControlLabel
              control={
                <Switch
                  size="small"
                  checked={redactPii}
                  onChange={(e) => setRedactPii(e.target.checked)}
                />
              }
              label={
                <Typography variant="body2" color="text.secondary">
                  {t(lang, 'grRedactPiiLabel')}
                </Typography>
              }
              sx={{ ml: { sm: 0.5 }, mr: 0, whiteSpace: 'nowrap' }}
            />

            <Button
              size="small"
              variant="outlined"
              color="inherit"
              startIcon={<DeleteOutlineRoundedIcon fontSize="small" />}
              onClick={() => {
                setMessages([]);
                setErrorText(null);
              }}
              disabled={messages.length === 0 && !errorText}
              sx={{ whiteSpace: 'nowrap', borderColor: 'divider' }}
            >
              {t(lang, 'grClearButton')}
            </Button>
          </Stack>

          {needsExternalUrl && (
            <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
              <TextField
                size="small"
                fullWidth
                label={t(lang, 'grExternalUrlLabel')}
                value={externalUrl}
                onChange={(e) => setExternalUrl(e.target.value)}
                placeholder={t(lang, 'grExternalUrlPlaceholder')}
              />

              {engine === 'ollama_guard' && (
                <TextField
                  size="small"
                  sx={{ minWidth: { sm: 190 } }}
                  label={t(lang, 'grGuardModelLabel')}
                  value={guardModel}
                  onChange={(e) => setGuardModel(e.target.value)}
                  placeholder={t(lang, 'grGuardModelPlaceholder')}
                />
              )}

              {engine === 'http_webhook' && (
                <TextField
                  size="small"
                  sx={{ minWidth: { sm: 220 } }}
                  name="secaudit_guardrail_secret"
                  label={t(lang, 'grExternalKeyLabel')}
                  type={showExtKey ? 'text' : 'password'}
                  value={externalApiKey}
                  onChange={(e) => setExternalApiKey(e.target.value)}
                  placeholder={t(lang, 'grExternalKeyPlaceholder')}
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
                            onClick={() => setShowExtKey((prev) => !prev)}
                            aria-label={showExtKey ? t(lang, 'hideApiKey') : t(lang, 'showApiKey')}
                          >
                            {showExtKey ? (
                              <VisibilityOffOutlinedIcon fontSize="small" />
                            ) : (
                              <VisibilityOutlinedIcon fontSize="small" />
                            )}
                          </IconButton>
                        </InputAdornment>
                      ),
                    },
                  }}
                />
              )}
            </Stack>
          )}
        </Stack>
      </Paper>

      {/* Quick Test Chips */}
      {presets.length > 0 && (
        <Stack spacing={1}>
          <Typography variant="caption" color="text.secondary">
            {t(lang, 'grQuickPromptsLabel')}
          </Typography>
          <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 1 }}>
            {presets.map((preset) => (
              <Chip
                key={preset.id}
                label={preset.label}
                variant="outlined"
                color={actionChipColor(preset.expected_action)}
                clickable
                disabled={sending}
                onClick={() => void sendPrompt(preset.prompt)}
                sx={{
                  height: 'auto',
                  py: 0.5,
                  '& .MuiChip-label': {
                    whiteSpace: 'normal',
                  },
                }}
              />
            ))}
          </Box>
        </Stack>
      )}

      {/* Chat Stream */}
      <Paper
        variant="outlined"
        sx={{
          p: 2.5,
          minHeight: 340,
          maxHeight: 520,
          overflowY: 'auto',
          display: 'flex',
          flexDirection: 'column',
          gap: 2,
        }}
      >
        {messages.length === 0 && !sending ? (
          <Stack
            alignItems="center"
            justifyContent="center"
            spacing={1.25}
            sx={{ flex: 1, py: 6, textAlign: 'center', color: 'text.secondary' }}
          >
            <ShieldOutlinedIcon sx={{ fontSize: 32, opacity: 0.45 }} />
            <Typography variant="body2" sx={{ maxWidth: 420 }}>
              {t(lang, 'grEmptyState')}
            </Typography>
          </Stack>
        ) : (
          messages.map((entry) => {
            if (entry.role === 'user') {
              return (
                <Box key={entry.id} sx={{ display: 'flex', justifyContent: 'flex-end' }}>
                  <Box
                    sx={(theme) => ({
                      maxWidth: '82%',
                      px: 2,
                      py: 1.25,
                      borderRadius: 2.5,
                      bgcolor: alpha(
                        theme.palette.primary.main,
                        theme.palette.mode === 'dark' ? 0.18 : 0.08,
                      ),
                      border: `1px solid ${alpha(theme.palette.primary.main, 0.24)}`,
                    })}
                  >
                    <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>
                      {entry.text}
                    </Typography>
                  </Box>
                </Box>
              );
            }

            const { response } = entry;
            const { guardrail } = response;
            const verdictColor = actionChipColor(guardrail.action);
            const verdictLabel = GUARDRAIL_ACTION_LABELS[lang][guardrail.action];

            return (
              <Box key={entry.id} sx={{ display: 'flex', justifyContent: 'flex-start' }}>
                <Paper
                  variant="outlined"
                  sx={{
                    width: '100%',
                    maxWidth: '94%',
                    p: 2,
                    display: 'flex',
                    flexDirection: 'column',
                    gap: 1.5,
                  }}
                >
                  {/* Verdict Header Strip */}
                  <Stack
                    direction="row"
                    spacing={1}
                    alignItems="center"
                    flexWrap="wrap"
                    useFlexGap
                  >
                    <Chip size="small" color={verdictColor} label={verdictLabel} />
                    <Chip
                      size="small"
                      variant="outlined"
                      label={t(lang, 'grRiskLabel', { score: guardrail.risk_score.toFixed(2) })}
                    />
                    <Chip
                      size="small"
                      variant="outlined"
                      label={guardrail.engine_used}
                      sx={{ color: 'text.secondary' }}
                    />
                    <Typography variant="caption" color="text.secondary" sx={{ ml: 'auto' }}>
                      {guardrail.latency_ms.toFixed(1)} ms
                    </Typography>
                  </Stack>

                  {/* Assistant Reply */}
                  <Typography variant="body2" sx={{ whiteSpace: 'pre-wrap' }}>
                    {response.assistant_reply}
                  </Typography>

                  {/* Subtle LLM Footer */}
                  <Typography variant="caption" color="text.secondary">
                    {response.llm_invoked
                      ? t(lang, 'grLlmInvoked', {
                          provider: response.provider_used ?? 'mock',
                          model: response.model_used ?? '',
                        })
                      : t(lang, 'grLlmBlocked')}
                  </Typography>

                  {/* Collapsed Inspection Details */}
                  <Accordion defaultExpanded={false}>
                    <AccordionSummary
                      expandIcon={<ExpandMoreIcon fontSize="small" />}
                      sx={{ minHeight: 38, '& .MuiAccordionSummary-content': { my: 0.75 } }}
                    >
                      <Typography variant="caption" fontWeight={600} color="text.secondary">
                        {t(lang, 'grInspectionDetails')}
                      </Typography>
                    </AccordionSummary>
                    <AccordionDetails sx={{ pt: 0.5, pb: 1.5 }}>
                      <Stack spacing={1.5}>
                        <Box>
                          <Typography
                            variant="caption"
                            color="text.secondary"
                            fontWeight={600}
                            display="block"
                            sx={{ mb: 0.5 }}
                          >
                            {t(lang, 'grCategories')}
                          </Typography>
                          {guardrail.categories.length > 0 ? (
                            <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
                              {guardrail.categories.map((cat) => (
                                <Chip key={cat} size="small" variant="outlined" label={cat} />
                              ))}
                            </Stack>
                          ) : (
                            <Typography variant="caption" color="text.secondary">
                              {t(lang, 'grNone')}
                            </Typography>
                          )}
                        </Box>

                        <Box>
                          <Typography
                            variant="caption"
                            color="text.secondary"
                            fontWeight={600}
                            display="block"
                            sx={{ mb: 0.5 }}
                          >
                            {t(lang, 'grReasons')}
                          </Typography>
                          {guardrail.reasons.length > 0 ? (
                            <Box component="ul" sx={{ m: 0, pl: 2.25 }}>
                              {guardrail.reasons.map((reason, idx) => (
                                <Typography
                                  key={`${idx}-${reason}`}
                                  component="li"
                                  variant="caption"
                                  color="text.secondary"
                                  sx={{ mb: 0.25 }}
                                >
                                  {reason}
                                </Typography>
                              ))}
                            </Box>
                          ) : (
                            <Typography variant="caption" color="text.secondary">
                              {t(lang, 'grNone')}
                            </Typography>
                          )}
                        </Box>

                        <Box>
                          <Typography
                            variant="caption"
                            color="text.secondary"
                            fontWeight={600}
                            display="block"
                            sx={{ mb: 0.5 }}
                          >
                            {t(lang, 'grRedactedPrompt')}
                          </Typography>
                          <Box
                            component="pre"
                            sx={(theme) => ({
                              m: 0,
                              p: 1.25,
                              borderRadius: 1.5,
                              border: `1px solid ${theme.palette.divider}`,
                              bgcolor:
                                theme.palette.mode === 'dark'
                                  ? alpha('#FFFFFF', 0.03)
                                  : alpha('#0F172A', 0.025),
                              fontFamily: MONO_FONT_FAMILY,
                              fontSize: '0.78rem',
                              lineHeight: 1.5,
                              whiteSpace: 'pre-wrap',
                              wordBreak: 'break-word',
                            })}
                          >
                            {guardrail.redacted_prompt}
                          </Box>
                        </Box>
                      </Stack>
                    </AccordionDetails>
                  </Accordion>
                </Paper>
              </Box>
            );
          })
        )}

        {sending && (
          <Stack direction="row" spacing={1.25} alignItems="center" sx={{ py: 0.5 }}>
            <CircularProgress size={16} />
            <Typography variant="caption" color="text.secondary">
              {t(lang, 'grScanning')}
            </Typography>
          </Stack>
        )}

        <div ref={scrollEndRef} />
      </Paper>

      {errorText && <Alert severity="error">{errorText}</Alert>}

      {/* Bottom Prompt Bar */}
      <Stack direction="row" spacing={1.25} alignItems="flex-end">
        <TextField
          fullWidth
          size="small"
          multiline
          maxRows={4}
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={handleKeyDown}
          placeholder={t(lang, 'grInputPlaceholder')}
          disabled={sending}
        />
        <Button
          variant="contained"
          onClick={() => void sendPrompt(draft)}
          disabled={sending || !draft.trim()}
          endIcon={
            sending ? (
              <CircularProgress size={15} color="inherit" />
            ) : (
              <SendRoundedIcon fontSize="small" />
            )
          }
          sx={{ height: 40, px: 2.25, whiteSpace: 'nowrap', flexShrink: 0 }}
        >
          {t(lang, 'grSendButton')}
        </Button>
      </Stack>
    </Stack>
  );
}
