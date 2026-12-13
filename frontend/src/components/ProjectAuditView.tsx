import { useMemo, useRef, useState, type ChangeEvent } from 'react';
import {
  Accordion,
  AccordionDetails,
  AccordionSummary,
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  Dialog,
  DialogContent,
  DialogTitle,
  Divider,
  IconButton,
  Paper,
  Stack,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  TextField,
  Typography,
} from '@mui/material';
import { alpha } from '@mui/material/styles';
import AutoAwesomeOutlinedIcon from '@mui/icons-material/AutoAwesomeOutlined';
import CloseIcon from '@mui/icons-material/Close';
import DeleteOutlineIcon from '@mui/icons-material/DeleteOutline';
import DescriptionOutlinedIcon from '@mui/icons-material/DescriptionOutlined';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import FolderZipOutlinedIcon from '@mui/icons-material/FolderZipOutlined';
import OpenInNewOutlinedIcon from '@mui/icons-material/OpenInNewOutlined';
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded';
import RocketLaunchOutlinedIcon from '@mui/icons-material/RocketLaunchOutlined';
import UploadFileOutlinedIcon from '@mui/icons-material/UploadFileOutlined';
import VisibilityOutlinedIcon from '@mui/icons-material/VisibilityOutlined';
import {
  ApiError,
  fetchDemoProject,
  generateProjectHtmlReport,
  runAudit,
  runProjectAudit,
} from '../api/client';
import { POLICY_ACTION_LABELS, SEVERITY_LABELS, t } from '../i18n/translations';
import { MONO_FONT_FAMILY } from '../theme';
import type {
  DecisionAction,
  Language,
  LLMConfig,
  ProjectAuditResponse,
  ProjectFileInput,
  ProjectFileResult,
  ScanMode,
  SeverityLevel,
} from '../types/api';
import PatchDiffView from './PatchDiffView';
import PatchVerificationCard from './PatchVerificationCard';

export interface ProjectAuditViewProps {
  lang: Language;
  llmConfig: LLMConfig;
  scanMode: ScanMode;
  apiBaseUrl: string;
}

const SUPPORTED_FILE_ACCEPT =
  '.py,.js,.jsx,.ts,.tsx,.c,.h,.cpp,.cc,.hpp,.sql,.yaml,.yml,.json,.env,Dockerfile';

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

function getSeverityChipTone(
  sev: string,
): 'error' | 'warning' | 'info' | 'success' | 'default' {
  const up = sev.toUpperCase();
  if (up === 'CRITICAL' || up === 'HIGH') return 'error';
  if (up === 'MEDIUM') return 'warning';
  if (up === 'LOW') return 'info';
  if (up === 'NONE') return 'success';
  return 'default';
}

function readFileAsText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(new Error(`Failed to read ${file.name}`));
    reader.readAsText(file);
  });
}

function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = typeof reader.result === 'string' ? reader.result : '';
      const commaIdx = result.indexOf(',');
      resolve(commaIdx >= 0 ? result.slice(commaIdx + 1) : result);
    };
    reader.onerror = () => reject(new Error(`Failed to read ${file.name}`));
    reader.readAsDataURL(file);
  });
}

export default function ProjectAuditView({
  lang,
  llmConfig,
  scanMode,
  apiBaseUrl,
}: ProjectAuditViewProps) {
  const [projectName, setProjectName] = useState('my-project');
  const [llmRiskyLimit, setLlmRiskyLimit] = useState(5);
  const [stagedFiles, setStagedFiles] = useState<ProjectFileInput[]>([]);
  const [stagedZip, setStagedZip] = useState<{ name: string; base64: string } | null>(
    null,
  );

  const [running, setRunning] = useState(false);
  const [loadingDemo, setLoadingDemo] = useState(false);
  const [projectResult, setProjectResult] = useState<ProjectAuditResponse | null>(null);
  const [selectedFilename, setSelectedFilename] = useState<string | null>(null);
  const [errorText, setErrorText] = useState<string | null>(null);

  const [analyzingSingle, setAnalyzingSingle] = useState(false);
  const [generatingReport, setGeneratingReport] = useState(false);
  const [generatedReport, setGeneratedReport] = useState<{
    html: string;
    filename: string;
  } | null>(null);
  const [reportPreviewOpen, setReportPreviewOpen] = useState(false);

  const multiFileInputRef = useRef<HTMLInputElement | null>(null);
  const zipInputRef = useRef<HTMLInputElement | null>(null);

  const selectedFile: ProjectFileResult | null = useMemo(() => {
    if (!projectResult || !selectedFilename) return null;
    return projectResult.files.find((f) => f.filename === selectedFilename) ?? null;
  }, [projectResult, selectedFilename]);

  const handleMultiFileUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const list = event.target.files;
    event.target.value = '';
    if (!list || list.length === 0) return;

    try {
      const loaded: ProjectFileInput[] = [];
      for (const file of Array.from(list)) {
        const text = await readFileAsText(file);
        loaded.push({ filename: file.name, code: text });
      }
      setStagedZip(null);
      setStagedFiles((prev) => [...prev, ...loaded]);
      setErrorText(null);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleZipUpload = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0];
    event.target.value = '';
    if (!file) return;

    try {
      const base64 = await readFileAsBase64(file);
      const cleanName = file.name.replace(/\.zip$/i, '') || 'uploaded-zip';
      setProjectName(cleanName);
      setStagedFiles([]);
      setStagedZip({ name: file.name, base64 });
      setErrorText(null);
    } catch (err) {
      setErrorText(err instanceof Error ? err.message : String(err));
    }
  };

  const handleLoadDemoProject = async () => {
    setLoadingDemo(true);
    setErrorText(null);
    try {
      const demo = await fetchDemoProject(apiBaseUrl);
      setProjectName(demo.project_name);
      setStagedZip(null);
      setStagedFiles(demo.files);
      setProjectResult(null);
      setSelectedFilename(null);
      setGeneratedReport(null);
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.code === 'NETWORK_ERROR'
            ? t(lang, 'errNetwork')
            : err.reason
          : err instanceof Error
            ? err.message
            : String(err);
      setErrorText(t(lang, 'errProjectFailed', { reason: msg }));
    } finally {
      setLoadingDemo(false);
    }
  };

  const handleClear = () => {
    setStagedFiles([]);
    setStagedZip(null);
    setProjectResult(null);
    setSelectedFilename(null);
    setGeneratedReport(null);
    setErrorText(null);
  };

  const handleRunProjectAudit = async () => {
    if (stagedFiles.length === 0 && !stagedZip) {
      setErrorText(t(lang, 'projEmptyQueue'));
      return;
    }

    setRunning(true);
    setErrorText(null);
    setGeneratedReport(null);
    setReportPreviewOpen(false);

    try {
      const response = await runProjectAudit(
        {
          project_name: projectName.trim() || 'uploaded-project',
          files: stagedFiles,
          zip_base64: stagedZip ? stagedZip.base64 : null,
          llm_risky_limit: llmRiskyLimit,
          scan_mode: scanMode,
          language: lang,
          llm_config: llmConfig,
        },
        apiBaseUrl,
      );
      setProjectResult(response);
      setSelectedFilename(response.files[0]?.filename ?? null);
    } catch (err) {
      const msg =
        err instanceof ApiError
          ? err.code === 'NETWORK_ERROR'
            ? t(lang, 'errNetwork')
            : err.reason
          : err instanceof Error
            ? err.message
            : String(err);
      setErrorText(t(lang, 'errProjectFailed', { reason: msg }));
    } finally {
      setRunning(false);
    }
  };

  const handleAnalyzeSelectedFile = async () => {
    if (!selectedFile || !projectResult || analyzingSingle) return;
    setAnalyzingSingle(true);
    setErrorText(null);
    try {
      const auditResp = await runAudit(
        {
          filename: selectedFile.filename,
          code: selectedFile.code,
          llm_config: llmConfig,
          language: lang,
          scan_mode: scanMode,
        },
        apiBaseUrl,
      );
      setProjectResult((prev) => {
        if (!prev) return prev;
        const updatedFiles = prev.files.map((item) =>
          item.filename === selectedFile.filename
            ? {
                ...item,
                llm_analyzed: true,
                audit_result: auditResp,
                policy_decision: auditResp.policy_decision,
                finding_count: Math.max(
                  item.static_findings.length,
                  auditResp.analysis.vulnerabilities.length,
                ),
              }
            : item,
        );
        return {
          ...prev,
          llm_analyzed_count: updatedFiles.filter((f) => f.llm_analyzed).length,
          files: updatedFiles,
        };
      });
      setGeneratedReport(null);
    } catch (err) {
      const msg =
        err instanceof ApiError ? err.reason : err instanceof Error ? err.message : String(err);
      setErrorText(t(lang, 'errAuditFailed', { reason: msg }));
    } finally {
      setAnalyzingSingle(false);
    }
  };

  const handleGenerateProjectHtmlReport = async () => {
    if (!projectResult || generatingReport) return;
    setGeneratingReport(true);
    setErrorText(null);
    try {
      const report = await generateProjectHtmlReport(
        { project_audit: projectResult, language: lang },
        apiBaseUrl,
      );
      setGeneratedReport(report);
      const blob = new Blob([report.html], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = report.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      const msg =
        err instanceof ApiError ? err.reason : err instanceof Error ? err.message : String(err);
      setErrorText(t(lang, 'errHtmlReportFailed', { reason: msg }));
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

  return (
    <Stack spacing={3}>
      {/* Upload & Controls Card */}
      <Paper variant="outlined" sx={{ p: { xs: 2, sm: 2.5 }, borderRadius: 2.5 }}>
        <Stack spacing={2}>
          <Box>
            <Typography variant="subtitle1" fontWeight={600}>
              {t(lang, 'projTitle')}
            </Typography>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 0.25 }}>
              {t(lang, 'projSubtitle')}
            </Typography>
          </Box>

          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: '1fr', sm: '1.4fr 0.8fr' },
              gap: 1.5,
            }}
          >
            <TextField
              size="small"
              fullWidth
              label={t(lang, 'projNameLabel')}
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              slotProps={{ htmlInput: { autoComplete: 'off' } }}
            />
            <TextField
              size="small"
              fullWidth
              type="number"
              label={t(lang, 'projLlmLimitLabel')}
              value={llmRiskyLimit}
              onChange={(e) => {
                const n = Number(e.target.value);
                if (Number.isFinite(n)) {
                  setLlmRiskyLimit(Math.max(0, Math.min(15, Math.round(n))));
                }
              }}
              slotProps={{ htmlInput: { min: 0, max: 15 } }}
            />
          </Box>

          <Stack
            direction="row"
            spacing={1.25}
            flexWrap="wrap"
            useFlexGap
            alignItems="center"
          >
            <input
              ref={multiFileInputRef}
              type="file"
              multiple
              accept={SUPPORTED_FILE_ACCEPT}
              hidden
              onChange={(e) => void handleMultiFileUpload(e)}
            />
            <Button
              variant="outlined"
              size="small"
              startIcon={<UploadFileOutlinedIcon fontSize="small" />}
              onClick={() => multiFileInputRef.current?.click()}
            >
              {t(lang, 'projUploadFilesBtn')}
            </Button>

            <input
              ref={zipInputRef}
              type="file"
              accept=".zip"
              hidden
              onChange={(e) => void handleZipUpload(e)}
            />
            <Button
              variant="outlined"
              size="small"
              startIcon={<FolderZipOutlinedIcon fontSize="small" />}
              onClick={() => zipInputRef.current?.click()}
            >
              {t(lang, 'projUploadZipBtn')}
            </Button>

            <Button
              variant="outlined"
              size="small"
              disabled={loadingDemo}
              startIcon={
                loadingDemo ? (
                  <CircularProgress size={14} color="inherit" />
                ) : (
                  <RocketLaunchOutlinedIcon fontSize="small" />
                )
              }
              onClick={() => void handleLoadDemoProject()}
            >
              {t(lang, 'projLoadDemoBtn')}
            </Button>

            {(stagedFiles.length > 0 || stagedZip || projectResult) && (
              <Button
                variant="text"
                size="small"
                color="inherit"
                startIcon={<DeleteOutlineIcon fontSize="small" />}
                onClick={handleClear}
              >
                {t(lang, 'projClearBtn')}
              </Button>
            )}
          </Stack>

          {/* Staged queue summary */}
          <Box
            sx={(theme) => ({
              p: 1.5,
              borderRadius: 2,
              border: `1px dashed ${theme.palette.divider}`,
              bgcolor:
                theme.palette.mode === 'dark'
                  ? alpha('#FFFFFF', 0.015)
                  : alpha('#0F172A', 0.015),
            })}
          >
            {stagedZip ? (
              <Stack direction="row" spacing={1} alignItems="center">
                <FolderZipOutlinedIcon fontSize="small" color="primary" />
                <Typography variant="body2" sx={{ fontFamily: MONO_FONT_FAMILY }}>
                  {t(lang, 'projQueuedZip', { name: stagedZip.name })}
                </Typography>
              </Stack>
            ) : stagedFiles.length > 0 ? (
              <Stack spacing={1}>
                <Typography variant="caption" color="text.secondary" fontWeight={600}>
                  {t(lang, 'projQueuedFiles', { count: stagedFiles.length })}
                </Typography>
                <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
                  {stagedFiles.map((f, idx) => (
                    <Chip
                      key={`${f.filename}-${idx}`}
                      size="small"
                      variant="outlined"
                      label={f.filename}
                      onDelete={() =>
                        setStagedFiles((prev) => prev.filter((_, i) => i !== idx))
                      }
                      sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.74rem' }}
                    />
                  ))}
                </Stack>
              </Stack>
            ) : (
              <Typography variant="body2" color="text.secondary">
                {t(lang, 'projEmptyQueue')}
              </Typography>
            )}
          </Box>

          <Stack direction="row" justifyContent="flex-end">
            <Button
              variant="contained"
              size="medium"
              disabled={running || (stagedFiles.length === 0 && !stagedZip)}
              onClick={() => void handleRunProjectAudit()}
              startIcon={
                running ? (
                  <CircularProgress size={16} color="inherit" />
                ) : (
                  <PlayArrowRoundedIcon fontSize="small" />
                )
              }
              sx={{ px: 2.5, py: 1 }}
            >
              {running ? t(lang, 'projRunning') : t(lang, 'projRunButton')}
            </Button>
          </Stack>
        </Stack>
      </Paper>

      {errorText && <Alert severity="error">{errorText}</Alert>}

      {/* Project Audit Results */}
      {projectResult && (
        <Stack spacing={2.5}>
          {/* 4-Card KPI Strip */}
          <Box
            sx={{
              display: 'grid',
              gridTemplateColumns: { xs: 'repeat(2, 1fr)', md: 'repeat(4, 1fr)' },
              gap: 1.5,
            }}
          >
            <Paper variant="outlined" sx={{ p: 2, borderRadius: 2 }}>
              <Typography variant="caption" color="text.secondary" fontWeight={600}>
                {t(lang, 'projKpiPolicy')}
              </Typography>
              <Box sx={{ mt: 1 }}>
                <Chip
                  size="small"
                  label={
                    POLICY_ACTION_LABELS[lang][
                      projectResult.overall_policy_decision.action
                    ]
                  }
                  color={getDecisionTone(projectResult.overall_policy_decision.action)}
                  sx={{ fontWeight: 700 }}
                />
              </Box>
            </Paper>

            <Paper variant="outlined" sx={{ p: 2, borderRadius: 2 }}>
              <Typography variant="caption" color="text.secondary" fontWeight={600}>
                {t(lang, 'projKpiFiles')}
              </Typography>
              <Typography variant="h5" fontWeight={700} sx={{ mt: 0.75 }}>
                {projectResult.scanned_files_count}
              </Typography>
            </Paper>

            <Paper variant="outlined" sx={{ p: 2, borderRadius: 2 }}>
              <Typography variant="caption" color="text.secondary" fontWeight={600}>
                {t(lang, 'projKpiFindings')}
              </Typography>
              <Typography variant="h5" fontWeight={700} sx={{ mt: 0.75 }}>
                {projectResult.total_findings_count}
              </Typography>
            </Paper>

            <Paper variant="outlined" sx={{ p: 2, borderRadius: 2 }}>
              <Typography variant="caption" color="text.secondary" fontWeight={600}>
                {t(lang, 'projKpiLlm')}
              </Typography>
              <Typography variant="h5" fontWeight={700} sx={{ mt: 0.75 }}>
                {projectResult.llm_analyzed_count}
              </Typography>
            </Paper>
          </Box>

          {/* Breakdown & Project HTML Report Bar */}
          <Stack
            direction={{ xs: 'column', sm: 'row' }}
            spacing={1.5}
            alignItems={{ xs: 'stretch', sm: 'center' }}
            justifyContent="space-between"
          >
            <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
              {Object.entries(projectResult.language_breakdown).map(([lg, cnt]) => (
                <Chip
                  key={lg}
                  size="small"
                  variant="outlined"
                  label={`${lg.toUpperCase()}: ${cnt}`}
                  sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.73rem' }}
                />
              ))}
              {Object.entries(projectResult.severity_breakdown)
                .filter(([, cnt]) => cnt > 0)
                .map(([sev, cnt]) => (
                  <Chip
                    key={sev}
                    size="small"
                    color={getSeverityChipTone(sev)}
                    label={`${SEVERITY_LABELS[lang][sev as SeverityLevel] ?? sev}: ${cnt}`}
                    sx={{ fontWeight: 600 }}
                  />
                ))}
            </Stack>

            <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
              <Button
                variant="outlined"
                size="small"
                disabled={generatingReport}
                startIcon={
                  generatingReport ? (
                    <CircularProgress size={14} color="inherit" />
                  ) : (
                    <DescriptionOutlinedIcon fontSize="small" />
                  )
                }
                onClick={() => void handleGenerateProjectHtmlReport()}
              >
                {generatingReport
                  ? t(lang, 'generatingHtmlReport')
                  : t(lang, 'projHtmlReportBtn')}
              </Button>
              {generatedReport && (
                <Button
                  variant="text"
                  size="small"
                  startIcon={<VisibilityOutlinedIcon fontSize="small" />}
                  onClick={() => setReportPreviewOpen(true)}
                >
                  {t(lang, 'previewHtmlReportButton')}
                </Button>
              )}
            </Stack>
          </Stack>

          {/* File Risk Matrix Table */}
          <TableContainer component={Paper} variant="outlined" sx={{ borderRadius: 2 }}>
            <Table size="small">
              <TableHead>
                <TableRow>
                  <TableCell>{t(lang, 'projTableFile')}</TableCell>
                  <TableCell>{t(lang, 'projTableLang')}</TableCell>
                  <TableCell align="center">{t(lang, 'projTableFindings')}</TableCell>
                  <TableCell>{t(lang, 'projTableHighest')}</TableCell>
                  <TableCell>{t(lang, 'projTableStage')}</TableCell>
                  <TableCell>{t(lang, 'projTablePolicy')}</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {projectResult.files.map((fr) => {
                  const isSelected = fr.filename === selectedFilename;
                  return (
                    <TableRow
                      key={fr.filename}
                      hover
                      selected={isSelected}
                      onClick={() => setSelectedFilename(fr.filename)}
                      sx={{ cursor: 'pointer' }}
                    >
                      <TableCell sx={{ fontFamily: MONO_FONT_FAMILY, fontWeight: 500 }}>
                        {fr.filename}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          variant="outlined"
                          label={fr.detected_language.toUpperCase()}
                          sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.7rem' }}
                        />
                      </TableCell>
                      <TableCell align="center" sx={{ fontFamily: MONO_FONT_FAMILY }}>
                        {fr.finding_count}
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          color={getSeverityChipTone(fr.highest_severity)}
                          label={
                            SEVERITY_LABELS[lang][fr.highest_severity as SeverityLevel] ??
                            fr.highest_severity
                          }
                        />
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          variant="outlined"
                          color={
                            fr.blocked_by_prompt_guard
                              ? 'error'
                              : fr.llm_analyzed
                                ? 'info'
                                : 'default'
                          }
                          label={
                            fr.blocked_by_prompt_guard
                              ? t(lang, 'projStageBlocked')
                              : fr.llm_analyzed
                                ? t(lang, 'projStageLlm')
                                : t(lang, 'projStageStatic')
                          }
                        />
                      </TableCell>
                      <TableCell>
                        <Chip
                          size="small"
                          color={getDecisionTone(fr.policy_decision.action)}
                          label={POLICY_ACTION_LABELS[lang][fr.policy_decision.action]}
                          sx={{ fontWeight: 600 }}
                        />
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>

          {/* Selected File Detail Card */}
          {selectedFile ? (
            <Paper variant="outlined" sx={{ p: { xs: 2, sm: 2.5 }, borderRadius: 2.5 }}>
              <Stack spacing={2}>
                <Stack
                  direction="row"
                  spacing={1}
                  alignItems="center"
                  justifyContent="space-between"
                  flexWrap="wrap"
                  useFlexGap
                >
                  <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <Typography
                      variant="subtitle1"
                      fontWeight={700}
                      sx={{ fontFamily: MONO_FONT_FAMILY }}
                    >
                      {selectedFile.filename}
                    </Typography>
                    <Chip
                      size="small"
                      variant="outlined"
                      label={selectedFile.detected_language.toUpperCase()}
                      sx={{ fontFamily: MONO_FONT_FAMILY }}
                    />
                    <Chip
                      size="small"
                      color={getDecisionTone(selectedFile.policy_decision.action)}
                      label={
                        POLICY_ACTION_LABELS[lang][selectedFile.policy_decision.action]
                      }
                    />
                  </Stack>

                  {!selectedFile.llm_analyzed && !selectedFile.blocked_by_prompt_guard && (
                    <Button
                      size="small"
                      variant="contained"
                      disabled={analyzingSingle}
                      startIcon={
                        analyzingSingle ? (
                          <CircularProgress size={14} color="inherit" />
                        ) : (
                          <AutoAwesomeOutlinedIcon fontSize="small" />
                        )
                      }
                      onClick={() => void handleAnalyzeSelectedFile()}
                    >
                      {analyzingSingle
                        ? t(lang, 'projAnalyzingFile')
                        : t(lang, 'projAnalyzeWithLlmBtn')}
                    </Button>
                  )}
                </Stack>

                <Divider />

                {selectedFile.blocked_by_prompt_guard ? (
                  <Alert severity="error">
                    <strong>{t(lang, 'blockedTitle')}:</strong>{' '}
                    {selectedFile.prompt_guard_reason}
                  </Alert>
                ) : selectedFile.audit_result ? (
                  <Stack spacing={2}>
                    <Typography variant="body2">
                      {selectedFile.audit_result.analysis.summary}
                    </Typography>

                    {selectedFile.audit_result.analysis.vulnerabilities.length > 0 && (
                      <Stack spacing={1}>
                        {selectedFile.audit_result.analysis.vulnerabilities.map(
                          (vuln, idx) => (
                            <Paper
                              key={`${vuln.cwe_id}-${vuln.line_number}-${idx}`}
                              variant="outlined"
                              sx={{ p: 1.5, borderRadius: 2 }}
                            >
                              <Stack
                                direction="row"
                                spacing={1}
                                alignItems="center"
                                flexWrap="wrap"
                                useFlexGap
                                sx={{ mb: 0.75 }}
                              >
                                <Chip
                                  size="small"
                                  color={getSeverityChipTone(vuln.severity)}
                                  label={SEVERITY_LABELS[lang][vuln.severity]}
                                />
                                <Chip
                                  size="small"
                                  variant="outlined"
                                  label={vuln.cwe_id}
                                  sx={{ fontFamily: MONO_FONT_FAMILY }}
                                />
                                <Typography
                                  variant="caption"
                                  color="text.secondary"
                                  sx={{ fontFamily: MONO_FONT_FAMILY }}
                                >
                                  {t(lang, 'lineLabel', { line: vuln.line_number })}
                                </Typography>
                                <Typography variant="subtitle2">{vuln.title}</Typography>
                              </Stack>
                              <Typography variant="body2" color="text.secondary">
                                {vuln.explanation}
                              </Typography>
                            </Paper>
                          ),
                        )}
                      </Stack>
                    )}

                    <PatchVerificationCard
                      lang={lang}
                      auditResult={selectedFile.audit_result}
                      originalCode={selectedFile.code}
                      apiBaseUrl={apiBaseUrl}
                    />

                    <PatchDiffView
                      lang={lang}
                      filename={selectedFile.filename}
                      originalCode={selectedFile.code}
                      patchedCode={selectedFile.audit_result.analysis.patched_code}
                      unifiedDiff={selectedFile.audit_result.unified_diff}
                      patchExplanation={
                        selectedFile.audit_result.analysis.patch_explanation
                      }
                    />
                  </Stack>
                ) : selectedFile.static_findings.length > 0 ? (
                  <Stack spacing={1}>
                    {selectedFile.static_findings.map((sf, idx) => (
                      <Paper
                        key={`${sf.rule_id}-${sf.line_number}-${idx}`}
                        variant="outlined"
                        sx={{ p: 1.5, borderRadius: 2 }}
                      >
                        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                          <Chip
                            size="small"
                            color={getSeverityChipTone(sf.severity)}
                            label={SEVERITY_LABELS[lang][sf.severity]}
                          />
                          <Chip
                            size="small"
                            variant="outlined"
                            label={`${sf.rule_id} / ${sf.cwe_id}`}
                            sx={{ fontFamily: MONO_FONT_FAMILY }}
                          />
                          <Typography variant="caption" color="text.secondary">
                            {t(lang, 'lineLabel', { line: sf.line_number })}
                          </Typography>
                        </Stack>
                        <Typography variant="body2" sx={{ mt: 0.75 }}>
                          {sf.message}
                        </Typography>
                      </Paper>
                    ))}
                  </Stack>
                ) : (
                  <Alert severity="success">{t(lang, 'noVulns')}</Alert>
                )}
              </Stack>
            </Paper>
          ) : (
            <Typography variant="body2" color="text.secondary">
              {t(lang, 'projSelectHint')}
            </Typography>
          )}

          {/* Skipped Files Accordion */}
          {projectResult.skipped_files.length > 0 && (
            <Accordion variant="outlined" disableGutters>
              <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                <Typography variant="subtitle2">
                  {t(lang, 'projSkippedTitle', {
                    count: projectResult.skipped_files.length,
                  })}
                </Typography>
              </AccordionSummary>
              <AccordionDetails>
                <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap>
                  {projectResult.skipped_files.map((sf, idx) => (
                    <Chip
                      key={`${sf.filename}-${idx}`}
                      size="small"
                      variant="outlined"
                      label={`${sf.filename} (${sf.reason})`}
                      sx={{ fontFamily: MONO_FONT_FAMILY, fontSize: '0.73rem' }}
                    />
                  ))}
                </Stack>
              </AccordionDetails>
            </Accordion>
          )}
        </Stack>
      )}

      {/* Project HTML Report Preview Dialog */}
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
            gap: 1,
          }}
        >
          <Typography variant="subtitle1" fontWeight={600} noWrap>
            {t(lang, 'htmlReportPreviewTitle')} — {generatedReport?.filename}
          </Typography>
          <Stack direction="row" spacing={1} alignItems="center">
            <Button
              size="small"
              variant="outlined"
              startIcon={<OpenInNewOutlinedIcon fontSize="small" />}
              onClick={handleOpenReportInNewTab}
            >
              {t(lang, 'htmlReportOpenNewTab')}
            </Button>
            <IconButton
              size="small"
              aria-label={t(lang, 'htmlReportClose')}
              onClick={() => setReportPreviewOpen(false)}
            >
              <CloseIcon fontSize="small" />
            </IconButton>
          </Stack>
        </DialogTitle>
        <DialogContent dividers sx={{ p: 0, height: '75vh' }}>
          {generatedReport && (
            <Box
              component="iframe"
              title={t(lang, 'htmlReportPreviewTitle')}
              srcDoc={generatedReport.html}
              sandbox="allow-same-origin"
              sx={{ width: '100%', height: '100%', border: 0, bgcolor: '#ffffff' }}
            />
          )}
        </DialogContent>
      </Dialog>
    </Stack>
  );
}
