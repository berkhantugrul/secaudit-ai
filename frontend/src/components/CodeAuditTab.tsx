import { useEffect, useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  AlertTitle,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogContent,
  DialogTitle,
  Divider,
  FormControl,
  IconButton,
  InputLabel,
  MenuItem,
  Paper,
  Select,
  Stack,
  Tab,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Tabs,
  TextField,
  ToggleButton,
  ToggleButtonGroup,
  Tooltip,
  Typography,
  type SelectChangeEvent,
} from '@mui/material';
import { alpha } from '@mui/material/styles';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CloseIcon from '@mui/icons-material/Close';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import DownloadOutlinedIcon from '@mui/icons-material/DownloadOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import FolderZipOutlinedIcon from '@mui/icons-material/FolderZipOutlined';
import InsertDriveFileOutlinedIcon from '@mui/icons-material/InsertDriveFileOutlined';
import OpenInNewOutlinedIcon from '@mui/icons-material/OpenInNewOutlined';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import UploadFileOutlinedIcon from '@mui/icons-material/UploadFileOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import {
  ApiError,
  PromptInjectionApiError,
  fetchPresets,
  generateHtmlReport,
  runAudit,
  summarizeAudit,
} from '../api/client';
import {
  POLICY_ACTION_LABELS,
  SCAN_MODE_LABELS,
  SEVERITY_LABELS,
  t,
} from '../i18n/translations';
import { MONO_FONT_FAMILY } from '../theme';
import type {
  AuditResponse,
  DecisionAction,
  DemoPreset,
  Language,
  LLMConfig,
  ScanMode,
  SeverityLevel,
  SummarizeResponse,
} from '../types/api';
import PatchDiffView from './PatchDiffView';
import PatchVerificationCard from './PatchVerificationCard';
import ProjectAuditView from './ProjectAuditView';

type AuditScope = 'single' | 'project';

function inferFormatLabel(filename: string): string {
  const leaf = (filename.split(/[\\/]/).pop() ?? '').toLowerCase();
  if (leaf === 'dockerfile' || leaf.startsWith('dockerfile.') || leaf.endsWith('.dockerfile')) {
    return 'DOCKERFILE';
  }
  if (leaf === '.env' || leaf.startsWith('.env.') || leaf.endsWith('.env')) {
    return 'DOTENV';
  }
  const ext = leaf.includes('.') ? leaf.slice(leaf.lastIndexOf('.')) : '';
  const map: Record<string, string> = {
    '.py': 'PYTHON',
    '.pyw': 'PYTHON',
    '.js': 'JAVASCRIPT',
    '.jsx': 'JAVASCRIPT',
    '.mjs': 'JAVASCRIPT',
    '.ts': 'TYPESCRIPT',
    '.tsx': 'TYPESCRIPT',
    '.c': 'C/C++',
    '.h': 'C/C++',
    '.cpp': 'C/C++',
    '.cc': 'C/C++',
    '.hpp': 'C/C++',
    '.sql': 'SQL',
    '.yaml': 'YAML',
    '.yml': 'YAML',
    '.json': 'JSON',
  };
  return map[ext] ?? 'PYTHON';
}

export interface CodeAuditTabProps {
  lang: Language;
  llmConfig: LLMConfig;
  apiBaseUrl: string;
}

type ResultInnerTab = 'findings' | 'patch' | 'guardrails';

const CUSTOM_PRESET_ID = 'custom';

function getDecisionTone(action: DecisionAction): 'success' | 'warning' | 'error' {
  switch (action) {
    case 'ALLOW':
      return 'success';
    case 'REQUIRE_HUMAN_REVIEW':
      return 'warning';
    case 'DENY':
      return 'error';
  }
}

function getSeverityTone(
  severity: SeverityLevel,
): 'error' | 'warning' | 'info' | 'default' {
  switch (severity) {
    case 'CRITICAL':
    case 'HIGH':
      return 'error';
    case 'MEDIUM':
      return 'warning';
    case 'LOW':
      return 'info';
    case 'INFO':
      return 'default';
  }
}

function getRiskChipTone(riskLevel: string): 'error' | 'warning' | 'success' | 'info' {
  const normalized = riskLevel.trim().toUpperCase();
  if (normalized.includes('CRIT') || normalized.includes('HIGH') || normalized.includes('YÜKSEK') || normalized.includes('KRİTİK')) {
    return 'error';
  }
  if (normalized.includes('MED') || normalized.includes('ORTA')) {
    return 'warning';
  }
  if (normalized.includes('LOW') || normalized.includes('DÜŞÜK') || normalized.includes('SAFE')) {
    return 'success';
  }
  return 'info';
}

function formatLatencyMs(ms: number): string {
  if (!Number.isFinite(ms)) return '0 ms';
  return Number.isInteger(ms) ? `${ms} ms` : `${ms.toFixed(1)} ms`;
}

function resolvePresetLabel(preset: DemoPreset, lang: Language): string {
  if (lang === 'tr' && preset.label_tr) {
    return preset.label_tr;
  }
  return preset.label;
}

function buildSanitizedReportJson(result: AuditResponse): string {
  return JSON.stringify(result, null, 2);
}

export default function CodeAuditTab({
  lang,
  llmConfig,
  apiBaseUrl,
}: CodeAuditTabProps) {
  const [auditScope, setAuditScope] = useState<AuditScope>('single');
  const [presets, setPresets] = useState<DemoPreset[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>(CUSTOM_PRESET_ID);
  const [scanMode, setScanMode] = useState<ScanMode>('hybrid');
  const [filename, setFilename] = useState<string>('snippet.py');
  const [code, setCode] = useState<string>('');

  const [running, setRunning] = useState(false);
  const [auditedCode, setAuditedCode] = useState<string>('');
  const [auditResult, setAuditResult] = useState<AuditResponse | null>(null);
  const [blockedError, setBlockedError] = useState<PromptInjectionApiError | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);

  const [summarizing, setSummarizing] = useState(false);
  const [summaryResult, setSummaryResult] = useState<SummarizeResponse | null>(null);
  const [summaryError, setSummaryError] = useState<string | null>(null);

  const [generatingReport, setGeneratingReport] = useState(false);
  const [generatedReport, setGeneratedReport] = useState<{
    html: string;
    filename: string;
  } | null>(null);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportPreviewOpen, setReportPreviewOpen] = useState(false);

  const [innerTab, setInnerTab] = useState<ResultInnerTab>('findings');

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const initializedFromPresetsRef = useRef(false);

  // Load localized demo presets while preserving selectedPresetId across EN <-> TR switches.
  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    fetchPresets(lang, apiBaseUrl, controller.signal)
      .then((list) => {
        if (!active || !Array.isArray(list)) return;
        setPresets(list);

        if (!initializedFromPresetsRef.current && list.length > 0) {
          initializedFromPresetsRef.current = true;
          const first = list[0];
          setSelectedPresetId(first.id);
          setFilename(first.filename);
          setCode(first.code);
        }
      })
      .catch((err) => {
        if (!active || (err instanceof DOMException && err.name === 'AbortError')) {
          return;
        }
        // Keep current preset list if backend is temporarily unreachable
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [lang, apiBaseUrl]);

  const effectivePresetValue = useMemo(() => {
    if (selectedPresetId === CUSTOM_PRESET_ID) {
      return CUSTOM_PRESET_ID;
    }
    return presets.some((item) => item.id === selectedPresetId)
      ? selectedPresetId
      : CUSTOM_PRESET_ID;
  }, [presets, selectedPresetId]);

  const handlePresetChange = (event: SelectChangeEvent<string>) => {
    const nextId = event.target.value;
    setSelectedPresetId(nextId);
    setBlockedError(null);
    setErrorText(null);
    setSummaryError(null);
    setReportError(null);

    if (nextId === CUSTOM_PRESET_ID) {
      return;
    }

    const match = presets.find((item) => item.id === nextId);
    if (match) {
      setFilename(match.filename);
      setCode(match.code);
      setAuditResult(null);
      setSummaryResult(null);
      setGeneratedReport(null);
      setReportPreviewOpen(false);
      setInnerTab('findings');
    }
  };

  const handleScanModeChange = (
    _event: React.MouseEvent<HTMLElement>,
    nextMode: ScanMode | null,
  ) => {
    if (nextMode) {
      setScanMode(nextMode);
    }
  };

  const handleFileUpload = (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === 'string' ? reader.result : '';
      initializedFromPresetsRef.current = true;
      setSelectedPresetId(CUSTOM_PRESET_ID);
      setFilename(file.name);
      setCode(content);
      setBlockedError(null);
      setErrorText(null);
      setAuditResult(null);
      setSummaryResult(null);
      setSummaryError(null);
      setGeneratedReport(null);
      setReportError(null);
      setReportPreviewOpen(false);
    };
    reader.readAsText(file);
  };

  const handleCodeChange = (nextCode: string) => {
    initializedFromPresetsRef.current = true;
    setCode(nextCode);
    if (selectedPresetId !== CUSTOM_PRESET_ID) {
      const activePreset = presets.find((p) => p.id === selectedPresetId);
      if (activePreset && activePreset.code !== nextCode) {
        setSelectedPresetId(CUSTOM_PRESET_ID);
      }
    }
  };

  const handleRunAudit = async () => {
    if (!code.trim()) {
      setErrorText(t(lang, 'errEmptyCode'));
      setBlockedError(null);
      return;
    }

    setRunning(true);
    setErrorText(null);
    setBlockedError(null);
    setSummaryResult(null);
    setSummaryError(null);
    setGeneratedReport(null);
    setReportError(null);
    setReportPreviewOpen(false);

    const submittedFilename = filename.trim() || 'snippet.py';
    const submittedCode = code;

    try {
      const response = await runAudit(
        {
          filename: submittedFilename,
          code: submittedCode,
          llm_config: llmConfig,
          language: lang,
          scan_mode: scanMode,
        },
        apiBaseUrl,
      );
      setAuditedCode(submittedCode);
      setAuditResult(response);
      setInnerTab('findings');
    } catch (err) {
      setAuditResult(null);
      if (err instanceof PromptInjectionApiError) {
        setBlockedError(err);
      } else if (err instanceof ApiError) {
        if (err.code === 'NETWORK_ERROR') {
          setErrorText(t(lang, 'errNetwork'));
        } else {
          setErrorText(t(lang, 'errAuditFailed', { reason: err.reason }));
        }
      } else {
        const message = err instanceof Error ? err.message : String(err);
        setErrorText(t(lang, 'errAuditFailed', { reason: message }));
      }
    } finally {
      setRunning(false);
    }
  };

  const handleSummarize = async () => {
    if (!auditResult || summarizing) return;

    setSummarizing(true);
    setSummaryError(null);

    try {
      const response = await summarizeAudit(
        {
          filename: auditResult.filename,
          analysis: auditResult.analysis,
          policy_decision: auditResult.policy_decision,
          ast_validation: auditResult.ast_validation,
          language: lang,
          llm_config: llmConfig,
        },
        apiBaseUrl,
      );
      setSummaryResult(response);
      setGeneratedReport(null);
      setReportError(null);
      setReportPreviewOpen(false);
    } catch (err) {
      if (err instanceof ApiError) {
        const reason =
          err.code === 'NETWORK_ERROR' ? t(lang, 'errNetwork') : err.reason;
        setSummaryError(t(lang, 'errSummaryFailed', { reason }));
      } else {
        const message = err instanceof Error ? err.message : String(err);
        setSummaryError(t(lang, 'errSummaryFailed', { reason: message }));
      }
    } finally {
      setSummarizing(false);
    }
  };

  const triggerHtmlDownload = (html: string, downloadFilename: string) => {
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = downloadFilename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleGenerateHtmlReport = async () => {
    if (!auditResult || generatingReport) return;

    setGeneratingReport(true);
    setReportError(null);

    try {
      const report = await generateHtmlReport(
        {
          audit: auditResult,
          original_code: auditedCode,
          executive_summary: summaryResult,
          language: lang,
        },
        apiBaseUrl,
      );
      setGeneratedReport(report);
      triggerHtmlDownload(report.html, report.filename);
    } catch (err) {
      if (err instanceof ApiError) {
        const reason =
          err.code === 'NETWORK_ERROR' ? t(lang, 'errNetwork') : err.reason;
        setReportError(t(lang, 'errHtmlReportFailed', { reason }));
      } else {
        const message = err instanceof Error ? err.message : String(err);
        setReportError(t(lang, 'errHtmlReportFailed', { reason: message }));
      }
    } finally {
      setGeneratingReport(false);
    }
  };

  const handleOpenReportInNewTab = () => {
    if (!generatedReport) return;
    const blob = new Blob([generatedReport.html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    window.open(url, '_blank', 'noopener,noreferrer');
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  };

  const handleDownloadJson = () => {
    if (!auditResult) return;
    const jsonPayload = buildSanitizedReportJson(auditResult);
    const blob = new Blob([jsonPayload], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const safeStem = auditResult.filename.replace(/[^a-zA-Z0-9._-]+/g, '_');
    const shortId = auditResult.request_id.slice(0, 8) || 'report';
    const link = document.createElement('a');
    link.href = url;
    link.download = `secaudit-${safeStem}-${shortId}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const sanitizedJsonText = useMemo(
    () => (auditResult ? buildSanitizedReportJson(auditResult) : ''),
    [auditResult],
  );

  const detectedFormatLabel = useMemo(
    () =>
      auditResult?.detected_language
        ? auditResult.detected_language.toUpperCase()
        : inferFormatLabel(filename),
    [auditResult?.detected_language, filename],
  );

  return (
    <Stack spacing={3}>
      {/* Scope Switcher: Single File vs Multi-File / ZIP Project */}
      <Stack
        direction="row"
        alignItems="center"
        justifyContent="space-between"
        flexWrap="wrap"
        useFlexGap
        spacing={1.5}
      >
        <ToggleButtonGroup
          size="small"
          exclusive
          value={auditScope}
          onChange={(_e, next: AuditScope | null) => {
            if (next) setAuditScope(next);
          }}
          sx={{
            '& .MuiToggleButton-root': {
              px: 1.75,
              py: 0.75,
              gap: 0.75,
              whiteSpace: 'nowrap',
            },
          }}
        >
          <ToggleButton value="single">
            <InsertDriveFileOutlinedIcon fontSize="small" />
            <span>{t(lang, 'auditScopeSingle')}</span>
          </ToggleButton>
          <ToggleButton value="project">
            <FolderZipOutlinedIcon fontSize="small" />
            <span>{t(lang, 'auditScopeProject')}</span>
          </ToggleButton>
        </ToggleButtonGroup>

        {auditScope === 'single' && (
          <Chip
            size="small"
            variant="outlined"
            label={t(lang, 'detectedLangBadge', { lang: detectedFormatLabel })}
            sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.74rem' }}
          />
        )}
      </Stack>

      {auditScope === 'project' ? (
        <ProjectAuditView
          lang={lang}
          llmConfig={llmConfig}
          scanMode={scanMode}
          apiBaseUrl={apiBaseUrl}
        />
      ) : (
        <>
      {/* Editor & Controls Card */}
      <Paper variant="outlined" sx={{ p: { xs: 2, sm: 2.5 }, borderRadius: 2.5 }}>
        <Stack spacing={2}>
          {/* Single-row toolbar on desktop, clean wrap on compact screens */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: {
                xs: '1fr',
                sm: '1fr auto',
                md: 'minmax(200px, 1.35fr) auto auto minmax(150px, 1fr)',
              },
              gap: 1.5,
              alignItems: 'center',
            }}
          >
            <FormControl size="small" fullWidth>
              <InputLabel id="audit-preset-select-label">
                {t(lang, 'presetLabel')}
              </InputLabel>
              <Select
                labelId="audit-preset-select-label"
                value={effectivePresetValue}
                label={t(lang, 'presetLabel')}
                onChange={handlePresetChange}
              >
                {presets.map((preset) => (
                  <MenuItem key={preset.id} value={preset.id}>
                    {resolvePresetLabel(preset, lang)}
                  </MenuItem>
                ))}
                <MenuItem value={CUSTOM_PRESET_ID}>
                  {t(lang, 'presetCustom')}
                </MenuItem>
              </Select>
            </FormControl>

            <ToggleButtonGroup
              size="small"
              exclusive
              value={scanMode}
              onChange={handleScanModeChange}
              aria-label={t(lang, 'scanModeLabel')}
              sx={{
                height: 40,
                justifySelf: { xs: 'stretch', sm: 'start' },
                '& .MuiToggleButton-root': {
                  px: 1.5,
                  whiteSpace: 'nowrap',
                  flexGrow: { xs: 1, sm: 0 },
                },
              }}
            >
              <ToggleButton value="hybrid">
                <Tooltip title={SCAN_MODE_LABELS[lang].hybrid}>
                  <span>{t(lang, 'scanModeHybrid')}</span>
                </Tooltip>
              </ToggleButton>
              <ToggleButton value="llm_only">
                <Tooltip title={SCAN_MODE_LABELS[lang].llm_only}>
                  <span>{t(lang, 'scanModeLlmOnly')}</span>
                </Tooltip>
              </ToggleButton>
            </ToggleButtonGroup>

            <Box>
              <input
                ref={fileInputRef}
                type="file"
                accept=".py,.js,.jsx,.ts,.tsx,.c,.h,.cpp,.cc,.hpp,.sql,.yaml,.yml,.json,.env,Dockerfile"
                hidden
                onChange={handleFileUpload}
              />
              <Button
                variant="outlined"
                size="small"
                startIcon={<UploadFileOutlinedIcon fontSize="small" />}
                onClick={() => fileInputRef.current?.click()}
                sx={{
                  height: 40,
                  px: 1.75,
                  whiteSpace: 'nowrap',
                  width: { xs: '100%', md: 'auto' },
                }}
              >
                {t(lang, 'uploadPyButton')}
              </Button>
            </Box>

            <TextField
              size="small"
              fullWidth
              label={t(lang, 'filenameLabel')}
              value={filename}
              onChange={(event) => setFilename(event.target.value)}
              slotProps={{
                htmlInput: {
                  spellCheck: false,
                  style: { fontFamily: MONO_FONT_FAMILY, fontSize: '0.84rem' },
                },
              }}
            />
          </Box>

          {/* Monospace Source Code Editor */}
          <TextField
            label={t(lang, 'codeLabel')}
            placeholder={t(lang, 'codePlaceholder')}
            value={code}
            onChange={(event) => handleCodeChange(event.target.value)}
            multiline
            minRows={10}
            maxRows={24}
            fullWidth
            slotProps={{
              htmlInput: {
                spellCheck: false,
                style: {
                  fontFamily: MONO_FONT_FAMILY,
                  fontSize: '0.84rem',
                  lineHeight: 1.6,
                },
              },
            }}
          />

          {/* Primary Action Bar */}
          <Stack direction="row" justifyContent="flex-end" alignItems="center">
            <Button
              variant="contained"
              size="medium"
              disabled={running}
              onClick={() => void handleRunAudit()}
              startIcon={
                running ? (
                  <CircularProgress size={16} color="inherit" />
                ) : (
                  <PlayArrowRoundedIcon fontSize="small" />
                )
              }
              sx={{ px: 2.5, py: 1 }}
            >
              {running ? t(lang, 'runningAudit') : t(lang, 'runAuditButton')}
            </Button>
          </Stack>
        </Stack>
      </Paper>

      {/* Layer 1 OWASP LLM01 Blocked Alert */}
      {blockedError && (
        <Alert severity="error" variant="standard">
          <AlertTitle sx={{ fontWeight: 600 }}>
            {t(lang, 'blockedTitle')}
          </AlertTitle>
          <Stack spacing={1.25} sx={{ mt: 0.5 }}>
            <Typography variant="body2">
              <strong>{t(lang, 'blockedReason')}:</strong> {blockedError.reason}
            </Typography>
            {blockedError.matched_rules.length > 0 && (
              <Stack direction="row" spacing={0.75} alignItems="center" flexWrap="wrap" useFlexGap>
                <Typography variant="caption" fontWeight={600} color="text.secondary">
                  {t(lang, 'blockedMatchedRules')}:
                </Typography>
                {blockedError.matched_rules.map((rule) => (
                  <Chip
                    key={rule}
                    label={rule}
                    size="small"
                    color="error"
                    variant="outlined"
                    sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.73rem' }}
                  />
                ))}
              </Stack>
            )}
            <Typography variant="caption" color="text.secondary">
              {t(lang, 'blockedFooter')}
            </Typography>
          </Stack>
        </Alert>
      )}

      {/* General Error Alert */}
      {errorText && <Alert severity="error">{errorText}</Alert>}

      {/* Audit Results Section */}
      {auditResult && (
        <Stack spacing={2.5}>
          {/* 4-Card KPI Strip */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: {
                xs: 'repeat(2, minmax(0, 1fr))',
                sm: 'repeat(4, minmax(0, 1fr))',
              },
              gap: 1.5,
            }}
          >
            <KpiCard label={t(lang, 'kpiPolicy')}>
              <Chip
                label={POLICY_ACTION_LABELS[lang][auditResult.policy_decision.action]}
                color={getDecisionTone(auditResult.policy_decision.action)}
                size="small"
                sx={{ fontWeight: 600, height: 28, px: 0.5 }}
              />
            </KpiCard>

            <KpiCard label={t(lang, 'kpiVulns')}>
              <Typography variant="h5" component="div" sx={{ lineHeight: 1.2 }}>
                {auditResult.analysis.vulnerabilities.length}
              </Typography>
            </KpiCard>

            <KpiCard label={t(lang, 'kpiAst')}>
              <Chip
                label={
                  auditResult.ast_validation.ast_valid
                    ? t(lang, 'kpiAstValid')
                    : t(lang, 'kpiAstInvalid')
                }
                color={auditResult.ast_validation.ast_valid ? 'success' : 'error'}
                variant="outlined"
                size="small"
                sx={{ fontWeight: 600, height: 28, px: 0.5 }}
              />
            </KpiCard>

            <KpiCard label={t(lang, 'kpiLatency')}>
              <Typography variant="h5" component="div" sx={{ lineHeight: 1.2 }}>
                {formatLatencyMs(auditResult.static_latency_ms)}
              </Typography>
            </KpiCard>
          </Box>

          {/* Concise OPA Policy Decision Alert */}
          <Alert severity={getDecisionTone(auditResult.policy_decision.action)}>
            <AlertTitle sx={{ fontWeight: 600, mb: 0.5 }}>
              {auditResult.policy_decision.action === 'DENY'
                ? t(lang, 'alertDeny')
                : auditResult.policy_decision.action === 'REQUIRE_HUMAN_REVIEW'
                  ? t(lang, 'alertReview')
                  : t(lang, 'alertAllow')}
            </AlertTitle>
            <Stack spacing={0.75}>
              <Stack
                direction="row"
                spacing={1.5}
                flexWrap="wrap"
                useFlexGap
                sx={{ color: 'text.secondary', fontSize: '0.8rem' }}
              >
                <span>
                  <strong>{t(lang, 'metaProvider')}:</strong> {auditResult.provider_used} /{' '}
                  {auditResult.model_used}
                </span>
                <span>
                  <strong>{t(lang, 'metaScanMode')}:</strong>{' '}
                  {auditResult.scan_mode_used === 'llm_only'
                    ? SCAN_MODE_LABELS[lang].llm_only
                    : SCAN_MODE_LABELS[lang].hybrid}
                </span>
                <span>
                  <strong>{t(lang, 'metaOpaEngine')}:</strong>{' '}
                  {auditResult.policy_decision.engine_mode}
                </span>
                <span>
                  <strong>{t(lang, 'metaRequestId')}:</strong>{' '}
                  {auditResult.request_id.slice(0, 8)}
                </span>
              </Stack>

              {auditResult.policy_decision.reasons.length > 0 && (
                <Box
                  component="ul"
                  sx={{ m: 0, pl: 2.25, '& li': { fontSize: '0.84rem', lineHeight: 1.5 } }}
                >
                  {auditResult.policy_decision.reasons.map((reason, idx) => (
                    <li key={`${idx}-${reason.slice(0, 24)}`}>{reason}</li>
                  ))}
                </Box>
              )}
            </Stack>
          </Alert>

          {/* Post-Audit Actions: AI Executive Summary & HTML Report */}
          <Stack spacing={1.5}>
            <Stack
              direction="row"
              spacing={1.25}
              flexWrap="wrap"
              useFlexGap
              alignItems="center"
            >
              <Button
                variant="outlined"
                size="medium"
                disabled={summarizing}
                onClick={() => void handleSummarize()}
                startIcon={
                  summarizing ? (
                    <CircularProgress size={16} color="inherit" />
                  ) : (
                    <AutoAwesomeOutlinedIcon fontSize="small" />
                  )
                }
              >
                {summarizing ? t(lang, 'summarizing') : t(lang, 'summarizeButton')}
              </Button>

              <Button
                variant="outlined"
                size="medium"
                disabled={generatingReport}
                onClick={() => void handleGenerateHtmlReport()}
                startIcon={
                  generatingReport ? (
                    <CircularProgress size={16} color="inherit" />
                  ) : (
                    <DescriptionOutlinedIcon fontSize="small" />
                  )
                }
              >
                {generatingReport
                  ? t(lang, 'generatingHtmlReport')
                  : t(lang, 'generateHtmlReportButton')}
              </Button>

              {generatedReport && (
                <Stack
                  direction="row"
                  spacing={1}
                  alignItems="center"
                  flexWrap="wrap"
                  useFlexGap
                >
                  <Button
                    variant="text"
                    size="small"
                    startIcon={<VisibilityOutlinedIcon fontSize="small" />}
                    onClick={() => setReportPreviewOpen(true)}
                  >
                    {t(lang, 'previewHtmlReportButton')}
                  </Button>
                  <Typography
                    variant="caption"
                    color="success.main"
                    sx={{ fontWeight: 500 }}
                  >
                    {t(lang, 'htmlReportDownloaded')}
                  </Typography>
                </Stack>
              )}
            </Stack>

            {summaryError && <Alert severity="error">{summaryError}</Alert>}
            {reportError && <Alert severity="error">{reportError}</Alert>}

            {summaryResult && (
              <Paper
                variant="outlined"
                sx={(theme) => ({
                  p: { xs: 2, sm: 2.5 },
                  borderRadius: 2.5,
                  borderColor: alpha(theme.palette.primary.main, 0.3),
                  bgcolor: alpha(
                    theme.palette.primary.main,
                    theme.palette.mode === 'dark' ? 0.08 : 0.035,
                  ),
                })}
              >
                <Stack spacing={1.5}>
                  <Stack
                    direction="row"
                    justifyContent="space-between"
                    alignItems="center"
                    flexWrap="wrap"
                    gap={1}
                  >
                    <Stack direction="row" spacing={1} alignItems="center">
                      <AutoAwesomeOutlinedIcon fontSize="small" color="primary" />
                      <Typography variant="subtitle1">
                        {t(lang, 'summaryCardTitle')}
                      </Typography>
                      <Chip
                        size="small"
                        color={getRiskChipTone(summaryResult.risk_level)}
                        label={`${t(lang, 'summaryRiskLabel')}: ${summaryResult.risk_level}`}
                        sx={{ fontWeight: 600 }}
                      />
                    </Stack>
                    <Typography variant="caption" color="text.secondary">
                      {summaryResult.provider_used} / {summaryResult.model_used}
                    </Typography>
                  </Stack>

                  <Typography variant="body2" sx={{ lineHeight: 1.65 }}>
                    {summaryResult.executive_summary}
                  </Typography>

                  {summaryResult.priority_actions.length > 0 && (
                    <Box>
                      <Typography
                        variant="caption"
                        fontWeight={600}
                        color="text.secondary"
                        display="block"
                        sx={{ mb: 0.5 }}
                      >
                        {t(lang, 'summaryActionsTitle')}
                      </Typography>
                      <Box
                        component="ul"
                        sx={{
                          m: 0,
                          pl: 2.5,
                          '& li': { fontSize: '0.875rem', lineHeight: 1.6, mb: 0.25 },
                        }}
                      >
                        {summaryResult.priority_actions.map((action, idx) => (
                          <li key={`${idx}-${action.slice(0, 20)}`}>{action}</li>
                        ))}
                      </Box>
                    </Box>
                  )}
                </Stack>
              </Paper>
            )}
          </Stack>

          {/* 3 Clean Inner MUI Tabs */}
          <Paper variant="outlined" sx={{ borderRadius: 2.5, overflow: 'hidden' }}>
            <Box sx={{ borderBottom: 1, borderColor: 'divider', px: { xs: 1, sm: 2 } }}>
              <Tabs
                value={innerTab}
                onChange={(_e, next: ResultInnerTab) => setInnerTab(next)}
                variant="scrollable"
                scrollButtons="auto"
              >
                <Tab
                  value="findings"
                  label={`${t(lang, 'innerTabFindings')} (${auditResult.analysis.vulnerabilities.length})`}
                />
                <Tab value="patch" label={t(lang, 'innerTabPatch')} />
                <Tab value="guardrails" label={t(lang, 'innerTabGuardrails')} />
              </Tabs>
            </Box>

            <Box sx={{ p: { xs: 2, sm: 2.5 } }}>
              {/* Inner Tab 1: Findings & PoC */}
              {innerTab === 'findings' && (
                <Stack spacing={2}>
                  {auditResult.analysis.summary && (
                    <Box
                      sx={(theme) => ({
                        p: 1.75,
                        borderRadius: 2,
                        border: `1px solid ${theme.palette.divider}`,
                        bgcolor:
                          theme.palette.mode === 'dark'
                            ? alpha('#FFFFFF', 0.02)
                            : alpha('#0F172A', 0.015),
                      })}
                    >
                      <Typography
                        variant="caption"
                        color="text.secondary"
                        fontWeight={600}
                        display="block"
                      >
                        {t(lang, 'execSummary')}
                      </Typography>
                      <Typography variant="body2" sx={{ mt: 0.5 }}>
                        {auditResult.analysis.summary}
                      </Typography>
                    </Box>
                  )}

                  {auditResult.analysis.vulnerabilities.length === 0 ? (
                    <Alert severity="success">{t(lang, 'noVulns')}</Alert>
                  ) : (
                    <Stack spacing={1.25}>
                      {auditResult.analysis.vulnerabilities.map((vuln, index) => (
                        <Accordion
                          key={`${vuln.cwe_id}-${vuln.line_number}-${index}`}
                          defaultExpanded={index === 0}
                        >
                          <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                            <Stack
                              direction="row"
                              spacing={1}
                              alignItems="center"
                              flexWrap="wrap"
                              useFlexGap
                              sx={{ pr: 1, width: '100%' }}
                            >
                              <Chip
                                size="small"
                                label={SEVERITY_LABELS[lang][vuln.severity]}
                                color={getSeverityTone(vuln.severity)}
                                sx={{ fontWeight: 600 }}
                              />
                              <Chip
                                size="small"
                                variant="outlined"
                                label={vuln.cwe_id}
                                sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.73rem' }}
                              />
                              <Chip
                                size="small"
                                variant="outlined"
                                label={vuln.owasp_category}
                              />
                              <Typography
                                variant="caption"
                                color="text.secondary"
                                sx={{ fontFamily: MONO_FONT_FAMILY }}
                              >
                                {t(lang, 'lineLabel', { line: vuln.line_number })}
                              </Typography>
                              <Typography variant="subtitle2" sx={{ ml: { sm: 0.5 } }}>
                                {vuln.title}
                              </Typography>
                            </Stack>
                          </AccordionSummary>
                          <AccordionDetails sx={{ pt: 0.5 }}>
                            <Stack spacing={1.5}>
                              <Box>
                                <Typography
                                  variant="caption"
                                  fontWeight={600}
                                  color="text.secondary"
                                  display="block"
                                >
                                  {t(lang, 'explanationLabel')}
                                </Typography>
                                <Typography variant="body2" sx={{ mt: 0.5 }}>
                                  {vuln.explanation}
                                </Typography>
                              </Box>

                              <Box>
                                <Typography
                                  variant="caption"
                                  fontWeight={600}
                                  color="text.secondary"
                                  display="block"
                                  sx={{ mb: 0.5 }}
                                >
                                  {t(lang, 'pocScenarioLabel')}
                                </Typography>
                                <Box
                                  component="pre"
                                  sx={(theme) => ({
                                    m: 0,
                                    p: 1.5,
                                    borderRadius: 1.5,
                                    border: `1px solid ${theme.palette.divider}`,
                                    bgcolor:
                                      theme.palette.mode === 'dark'
                                        ? alpha('#FFFFFF', 0.03)
                                        : alpha('#0F172A', 0.03),
                                    fontFamily: MONO_FONT_FAMILY,
                                    fontSize: '0.8rem',
                                    lineHeight: 1.6,
                                    whiteSpace: 'pre-wrap',
                                    wordBreak: 'break-word',
                                    overflowX: 'auto',
                                  })}
                                >
                                  {vuln.poc_scenario}
                                </Box>
                              </Box>
                            </Stack>
                          </AccordionDetails>
                        </Accordion>
                      ))}
                    </Stack>
                  )}
                </Stack>
              )}

              {/* Inner Tab 2: Patch & Diff + EU AI Act Art. 14 Human Verification */}
              {innerTab === 'patch' && (
                <Stack spacing={2.5}>
                  <PatchVerificationCard
                    lang={lang}
                    auditResult={auditResult}
                    originalCode={auditedCode}
                    apiBaseUrl={apiBaseUrl}
                    onApplyToEditor={(nextPatched) => {
                      handleCodeChange(nextPatched);
                    }}
                  />
                  <PatchDiffView
                    lang={lang}
                    filename={auditResult.filename}
                    originalCode={auditedCode}
                    patchedCode={auditResult.analysis.patched_code}
                    unifiedDiff={auditResult.unified_diff}
                    patchExplanation={auditResult.analysis.patch_explanation}
                  />
                </Stack>
              )}

              {/* Inner Tab 3: Guardrails & JSON */}
              {innerTab === 'guardrails' && (
                <Stack spacing={3}>
                  {/* 1. Pre-Scan SAST + AST Table */}
                  <Stack spacing={1.25}>
                    <Typography variant="subtitle2">
                      {t(lang, 'sastSectionTitle', {
                        count: auditResult.static_findings.length,
                      })}
                    </Typography>

                    {auditResult.scan_mode_used === 'llm_only' &&
                    auditResult.static_findings.length === 0 ? (
                      <Alert severity="info">{t(lang, 'sastSkipped')}</Alert>
                    ) : auditResult.static_findings.length === 0 ? (
                      <Typography variant="body2" color="text.secondary">
                        {t(lang, 'sastNoFindings')}
                      </Typography>
                    ) : (
                      <TableContainer
                        component={Paper}
                        variant="outlined"
                        sx={{ borderRadius: 2 }}
                      >
                        <Table size="small">
                          <TableHead>
                            <TableRow>
                              <TableCell>{t(lang, 'colTool')}</TableCell>
                              <TableCell>{t(lang, 'colRule')}</TableCell>
                              <TableCell>{t(lang, 'colCwe')}</TableCell>
                              <TableCell>{t(lang, 'colSeverity')}</TableCell>
                              <TableCell>{t(lang, 'colLine')}</TableCell>
                              <TableCell>{t(lang, 'colMessage')}</TableCell>
                            </TableRow>
                          </TableHead>
                          <TableBody>
                            {auditResult.static_findings.map((finding, idx) => (
                              <TableRow
                                key={`${finding.tool}-${finding.rule_id}-${finding.line_number}-${idx}`}
                              >
                                <TableCell sx={{ whiteSpace: 'nowrap' }}>
                                  {finding.tool}
                                </TableCell>
                                <TableCell
                                  sx={{
                                    fontFamily: MONO_FONT_FAMILY,
                                    fontSize: '0.78rem',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {finding.rule_id}
                                </TableCell>
                                <TableCell
                                  sx={{
                                    fontFamily: MONO_FONT_FAMILY,
                                    fontSize: '0.78rem',
                                    whiteSpace: 'nowrap',
                                  }}
                                >
                                  {finding.cwe_id}
                                </TableCell>
                                <TableCell>
                                  <Chip
                                    size="small"
                                    label={SEVERITY_LABELS[lang][finding.severity]}
                                    color={getSeverityTone(finding.severity)}
                                  />
                                </TableCell>
                                <TableCell
                                  sx={{
                                    fontFamily: MONO_FONT_FAMILY,
                                    fontSize: '0.78rem',
                                  }}
                                >
                                  {finding.line_number}
                                </TableCell>
                                <TableCell>{finding.message}</TableCell>
                              </TableRow>
                            ))}
                          </TableBody>
                        </Table>
                      </TableContainer>
                    )}
                  </Stack>

                  <Divider />

                  {/* 2. Post-Generation AST Output Filter */}
                  <Stack spacing={1.5}>
                    <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap">
                      <Typography variant="subtitle2">
                        {t(lang, 'astSectionTitle')}
                      </Typography>
                      <Chip
                        size="small"
                        color={auditResult.ast_validation.ast_valid ? 'success' : 'error'}
                        label={
                          auditResult.ast_validation.ast_valid
                            ? t(lang, 'astSyntaxValid')
                            : t(lang, 'astSyntaxError')
                        }
                      />
                    </Stack>

                    {auditResult.ast_validation.syntax_error && (
                      <Alert severity="error">
                        {auditResult.ast_validation.syntax_error}
                      </Alert>
                    )}

                    <AstChipGroup
                      label={t(lang, 'astImportedModules')}
                      items={auditResult.ast_validation.imported_modules}
                      emptyLabel={t(lang, 'astNone')}
                      color="default"
                    />
                    <AstChipGroup
                      label={t(lang, 'astFlaggedImports')}
                      items={auditResult.ast_validation.flagged_imports}
                      emptyLabel={t(lang, 'astNone')}
                      color="warning"
                    />
                    <AstChipGroup
                      label={t(lang, 'astDangerousCalls')}
                      items={auditResult.ast_validation.dangerous_calls}
                      emptyLabel={t(lang, 'astNone')}
                      color="error"
                    />
                  </Stack>

                  <Divider />

                  {/* 3. OPA / Rego Policy Summary */}
                  <Stack spacing={1.25}>
                    <Typography variant="subtitle2">
                      {t(lang, 'opaSectionTitle')}
                    </Typography>

                    <Stack direction="row" spacing={2.5} flexWrap="wrap" useFlexGap>
                      <Box>
                        <Typography variant="caption" color="text.secondary" display="block">
                          {t(lang, 'opaAction')}
                        </Typography>
                        <Chip
                          size="small"
                          color={getDecisionTone(auditResult.policy_decision.action)}
                          label={POLICY_ACTION_LABELS[lang][auditResult.policy_decision.action]}
                          sx={{ mt: 0.5, fontWeight: 600 }}
                        />
                      </Box>

                      <Box>
                        <Typography variant="caption" color="text.secondary" display="block">
                          {t(lang, 'opaEngineMode')}
                        </Typography>
                        <Typography
                          variant="body2"
                          sx={{ mt: 0.75, fontFamily: MONO_FONT_FAMILY }}
                        >
                          {auditResult.policy_decision.engine_mode}
                        </Typography>
                      </Box>

                      <Box>
                        <Typography variant="caption" color="text.secondary" display="block">
                          {t(lang, 'opaHumanSignoff')}
                        </Typography>
                        <Typography variant="body2" sx={{ mt: 0.75 }}>
                          {auditResult.policy_decision.requires_human_signoff
                            ? t(lang, 'yes')
                            : t(lang, 'no')}
                        </Typography>
                      </Box>
                    </Stack>

                    {auditResult.policy_decision.reasons.length > 0 && (
                      <Box>
                        <Typography variant="caption" color="text.secondary" display="block">
                          {t(lang, 'opaReasons')}
                        </Typography>
                        <Box
                          component="ul"
                          sx={{
                            m: 0,
                            mt: 0.5,
                            pl: 2.25,
                            '& li': { fontSize: '0.84rem', lineHeight: 1.55 },
                          }}
                        >
                          {auditResult.policy_decision.reasons.map((reason, idx) => (
                            <li key={`${idx}-${reason.slice(0, 24)}`}>{reason}</li>
                          ))}
                        </Box>
                      </Box>
                    )}
                  </Stack>

                  <Divider />

                  {/* 4. Sanitized JSON Export & Collapsible Preview */}
                  <Stack spacing={1.25}>
                    <Stack
                      direction="row"
                      justifyContent="space-between"
                      alignItems="center"
                      flexWrap="wrap"
                      gap={1}
                    >
                      <Box>
                        <Typography variant="subtitle2">
                          {t(lang, 'jsonSectionTitle')}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                          {t(lang, 'jsonSanitizedNote')}
                        </Typography>
                      </Box>
                      <Button
                        size="small"
                        variant="outlined"
                        startIcon={<DownloadOutlinedIcon fontSize="small" />}
                        onClick={handleDownloadJson}
                      >
                        {t(lang, 'jsonDownloadButton')}
                      </Button>
                    </Stack>

                    <Accordion>
                      <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                        <Typography variant="body2" fontWeight={500}>
                          {auditResult.filename} · JSON
                        </Typography>
                      </AccordionSummary>
                      <AccordionDetails sx={{ p: 0 }}>
                        <Box
                          component="pre"
                          sx={(theme) => ({
                            m: 0,
                            p: 1.75,
                            maxHeight: 380,
                            overflow: 'auto',
                            borderTop: `1px solid ${theme.palette.divider}`,
                            fontFamily: MONO_FONT_FAMILY,
                            fontSize: '0.78rem',
                            lineHeight: 1.55,
                          })}
                        >
                          {sanitizedJsonText}
                        </Box>
                      </AccordionDetails>
                    </Accordion>
                  </Stack>
                </Stack>
              )}
            </Box>
          </Paper>
          {/* HTML Report Preview Dialog */}
          <Dialog
            open={reportPreviewOpen && Boolean(generatedReport)}
            onClose={() => setReportPreviewOpen(false)}
            maxWidth="lg"
            fullWidth
          >
            <DialogTitle
              sx={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 1.5,
                py: 1.5,
                px: 2.5,
                borderBottom: 1,
                borderColor: 'divider',
              }}
            >
              <Stack
                direction="row"
                spacing={1.25}
                alignItems="center"
                sx={{ minWidth: 0 }}
              >
                <DescriptionOutlinedIcon fontSize="small" color="primary" />
                <Typography variant="subtitle1" noWrap>
                  {t(lang, 'htmlReportPreviewTitle')}
                </Typography>
                {generatedReport && (
                  <Chip
                    size="small"
                    variant="outlined"
                    label={generatedReport.filename}
                    sx={{
                      fontFamily: MONO_FONT_FAMILY,
                      fontSize: '0.74rem',
                      display: { xs: 'none', sm: 'inline-flex' },
                    }}
                  />
                )}
              </Stack>

              <Stack direction="row" spacing={0.5} alignItems="center">
                {generatedReport && (
                  <>
                    <Tooltip title={t(lang, 'generateHtmlReportButton')}>
                      <IconButton
                        size="small"
                        onClick={() =>
                          triggerHtmlDownload(
                            generatedReport.html,
                            generatedReport.filename,
                          )
                        }
                        aria-label={t(lang, 'generateHtmlReportButton')}
                      >
                        <DownloadOutlinedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                    <Tooltip title={t(lang, 'htmlReportOpenNewTab')}>
                      <IconButton
                        size="small"
                        onClick={handleOpenReportInNewTab}
                        aria-label={t(lang, 'htmlReportOpenNewTab')}
                      >
                        <OpenInNewOutlinedIcon fontSize="small" />
                      </IconButton>
                    </Tooltip>
                  </>
                )}
                <Tooltip title={t(lang, 'htmlReportClose')}>
                  <IconButton
                    size="small"
                    onClick={() => setReportPreviewOpen(false)}
                    aria-label={t(lang, 'htmlReportClose')}
                  >
                    <CloseIcon fontSize="small" />
                  </IconButton>
                </Tooltip>
              </Stack>
            </DialogTitle>
            <DialogContent sx={{ p: 0 }}>
              {generatedReport && (
                <Box
                  component="iframe"
                  title={generatedReport.filename}
                  srcDoc={generatedReport.html}
                  sandbox=""
                  sx={{
                    width: '100%',
                    height: '76vh',
                    border: 0,
                    display: 'block',
                    bgcolor: 'background.default',
                  }}
                />
              )}
            </DialogContent>
          </Dialog>
        </Stack>
      )}
        </>
      )}
    </Stack>
  );
}

interface KpiCardProps {
  label: string;
  children: React.ReactNode;
}

function KpiCard({ label, children }: KpiCardProps) {
  return (
    <Paper
      variant="outlined"
      sx={{
        p: 2,
        borderRadius: 2,
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'space-between',
        gap: 1,
        minWidth: 0,
      }}
    >
      <Typography variant="caption" color="text.secondary" fontWeight={600}>
        {label}
      </Typography>
      <Box sx={{ display: 'flex', alignItems: 'center', minHeight: 30 }}>
        {children}
      </Box>
    </Paper>
  );
}

interface AstChipGroupProps {
  label: string;
  items: string[];
  emptyLabel: string;
  color: 'default' | 'warning' | 'error';
}

function AstChipGroup({ label, items, emptyLabel, color }: AstChipGroupProps) {
  return (
    <Box>
      <Typography
        variant="caption"
        color="text.secondary"
        fontWeight={600}
        display="block"
        sx={{ mb: 0.75 }}
      >
        {label}
      </Typography>
      {items.length === 0 ? (
        <Typography variant="body2" color="text.secondary">
          {emptyLabel}
        </Typography>
      ) : (
        <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
          {items.map((item) => (
            <Chip
              key={item}
              size="small"
              label={item}
              color={color}
              variant={color === 'default' ? 'outlined' : 'filled'}
              sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.74rem' }}
            />
          ))}
        </Stack>
      )}
    </Box>
  );
}
