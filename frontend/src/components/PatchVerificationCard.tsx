import { useEffect, useState } from 'react';
import {
  Alert,
  AlertTitle,
  Box,
  Button,
  Checkbox,
  Chip,
  CircularProgress,
  FormControlLabel,
  Paper,
  Stack,
  TextField,
  Typography,
} from '@mui/material';
import { alpha } from '@mui/material/styles';
import CheckCircleOutlineIcon from '@mui/icons-material/CheckCircleOutline';
import DownloadOutlinedIcon from '@mui/icons-material/DownloadOutlined';
import EditNoteOutlinedIcon from '@mui/icons-material/EditNoteOutlined';
import VerifiedUserOutlinedIcon from '@mui/icons-material/VerifiedUserOutlined';
import { ApiError, verifyPatch } from '../api/client';
import { POLICY_ACTION_LABELS, t } from '../i18n/translations';
import { MONO_FONT_FAMILY } from '../theme';
import type {
  AuditResponse,
  DecisionAction,
  Language,
  PatchVerifyResponse,
} from '../types/api';

export interface PatchVerificationCardProps {
  lang: Language;
  auditResult: AuditResponse;
  originalCode: string;
  apiBaseUrl: string;
  onApplyToEditor?: (patchedCode: string) => void;
}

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

export default function PatchVerificationCard({
  lang,
  auditResult,
  originalCode,
  apiBaseUrl,
  onApplyToEditor,
}: PatchVerificationCardProps) {
  const isDenied = auditResult.policy_decision.action === 'DENY';
  const requiresApproval =
    auditResult.policy_decision.action === 'REQUIRE_HUMAN_REVIEW';

  const [humanApproved, setHumanApproved] = useState<boolean>(!requiresApproval);
  const [reviewerNote, setReviewerNote] = useState<string>('');
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<PatchVerifyResponse | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [loadedIntoEditor, setLoadedIntoEditor] = useState(false);

  // Reset state whenever a new audit result arrives
  useEffect(() => {
    setHumanApproved(auditResult.policy_decision.action !== 'REQUIRE_HUMAN_REVIEW');
    setReviewerNote('');
    setVerifyResult(null);
    setVerifyError(null);
    setLoadedIntoEditor(false);
  }, [auditResult.request_id, auditResult.policy_decision.action]);

  const handleVerify = async () => {
    if (verifying || isDenied) return;
    setVerifying(true);
    setVerifyError(null);

    const originalFindingCount = Math.max(
      auditResult.static_findings.length,
      auditResult.analysis.vulnerabilities.length,
    );

    try {
      const response = await verifyPatch(
        {
          filename: auditResult.filename,
          original_code: originalCode,
          patched_code: auditResult.analysis.patched_code,
          original_policy_action: auditResult.policy_decision.action,
          original_finding_count: originalFindingCount,
          human_approved: humanApproved,
          reviewer_note: reviewerNote.trim() || null,
          language: lang,
        },
        apiBaseUrl,
      );
      setVerifyResult(response);
    } catch (err) {
      if (err instanceof ApiError) {
        const reason =
          err.code === 'NETWORK_ERROR' ? t(lang, 'errNetwork') : err.reason;
        setVerifyError(t(lang, 'errVerifyFailed', { reason }));
      } else {
        const message = err instanceof Error ? err.message : String(err);
        setVerifyError(t(lang, 'errVerifyFailed', { reason: message }));
      }
    } finally {
      setVerifying(false);
    }
  };

  const handleDownloadPatched = () => {
    const blob = new Blob([auditResult.analysis.patched_code], {
      type: 'text/plain;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const leaf = auditResult.filename.split(/[\\/]/).pop() || 'patched.txt';
    const link = document.createElement('a');
    link.href = url;
    link.download = `patched_${leaf}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleLoadIntoEditor = () => {
    if (!onApplyToEditor) return;
    onApplyToEditor(auditResult.analysis.patched_code);
    setLoadedIntoEditor(true);
  };

  return (
    <Paper
      variant="outlined"
      sx={(theme) => ({
        p: 2,
        borderRadius: 2,
        bgcolor:
          theme.palette.mode === 'dark'
            ? alpha('#FFFFFF', 0.02)
            : alpha('#0F172A', 0.015),
      })}
    >
      <Stack spacing={1.5}>
        <Stack
          direction="row"
          spacing={1}
          alignItems="center"
          justifyContent="space-between"
          flexWrap="wrap"
          useFlexGap
        >
          <Stack direction="row" spacing={1} alignItems="center">
            <VerifiedUserOutlinedIcon fontSize="small" color="primary" />
            <Typography variant="subtitle2">{t(lang, 'verifyTitle')}</Typography>
          </Stack>
          <Chip
            size="small"
            variant="outlined"
            label={POLICY_ACTION_LABELS[lang][auditResult.policy_decision.action]}
            color={getDecisionTone(auditResult.policy_decision.action)}
            sx={{ fontWeight: 600 }}
          />
        </Stack>

        {isDenied ? (
          <Alert severity="error" variant="outlined">
            {t(lang, 'verifyDenyNotice')}
          </Alert>
        ) : (
          <>
            {requiresApproval && (
              <FormControlLabel
                control={
                  <Checkbox
                    size="small"
                    checked={humanApproved}
                    onChange={(e) => setHumanApproved(e.target.checked)}
                  />
                }
                label={
                  <Typography variant="body2">
                    {t(lang, 'verifyApprovalLabel')}
                  </Typography>
                }
              />
            )}

            <Stack
              direction={{ xs: 'column', sm: 'row' }}
              spacing={1.25}
              alignItems={{ xs: 'stretch', sm: 'center' }}
            >
              <TextField
                size="small"
                fullWidth
                label={t(lang, 'verifyReviewerNoteLabel')}
                placeholder={t(lang, 'verifyReviewerNotePlaceholder')}
                value={reviewerNote}
                onChange={(e) => setReviewerNote(e.target.value)}
                slotProps={{ htmlInput: { autoComplete: 'off' } }}
              />
              <Button
                variant="contained"
                size="medium"
                disabled={verifying || (requiresApproval && !humanApproved)}
                onClick={() => void handleVerify()}
                startIcon={
                  verifying ? (
                    <CircularProgress size={16} color="inherit" />
                  ) : (
                    <CheckCircleOutlineIcon fontSize="small" />
                  )
                }
                sx={{ whiteSpace: 'nowrap', px: 2.25, height: 40 }}
              >
                {verifying ? t(lang, 'verifyingButton') : t(lang, 'verifyButton')}
              </Button>
            </Stack>
          </>
        )}

        {verifyError && <Alert severity="error">{verifyError}</Alert>}

        {verifyResult && (
          <Alert
            severity={verifyResult.verification_passed ? 'success' : 'warning'}
            variant="standard"
            sx={{ borderRadius: 2 }}
          >
            <AlertTitle sx={{ fontWeight: 600 }}>
              {verifyResult.verification_passed
                ? t(lang, 'verifyPassedTitle')
                : t(lang, 'verifyRemainingTitle')}
            </AlertTitle>
            <Stack spacing={1.25} sx={{ mt: 0.5 }}>
              <Stack
                direction="row"
                spacing={1}
                flexWrap="wrap"
                useFlexGap
                alignItems="center"
              >
                <Chip
                  size="small"
                  color={verifyResult.after_finding_count === 0 ? 'success' : 'warning'}
                  label={t(lang, 'verifyBeforeAfterFindings', {
                    before: verifyResult.before_finding_count,
                    after: verifyResult.after_finding_count,
                  })}
                  sx={{ fontFamily: MONO_FONT_FAMILY, fontWeight: 600 }}
                />
                <Chip
                  size="small"
                  color={getDecisionTone(verifyResult.after_policy_action)}
                  label={t(lang, 'verifyBeforeAfterPolicy', {
                    before: POLICY_ACTION_LABELS[lang][verifyResult.before_policy_action],
                    after: POLICY_ACTION_LABELS[lang][verifyResult.after_policy_action],
                  })}
                  sx={{ fontWeight: 600 }}
                />
                <Chip
                  size="small"
                  variant="outlined"
                  label={t(lang, 'verifyResolvedBadge', {
                    count: verifyResult.resolved_finding_count,
                  })}
                />
                <Typography
                  variant="caption"
                  color="text.secondary"
                  sx={{ fontFamily: MONO_FONT_FAMILY }}
                >
                  {verifyResult.latency_ms.toFixed(1)} ms
                </Typography>
              </Stack>

              <Box>
                <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
                  {onApplyToEditor && (
                    <Button
                      size="small"
                      variant="outlined"
                      startIcon={<EditNoteOutlinedIcon fontSize="small" />}
                      onClick={handleLoadIntoEditor}
                    >
                      {loadedIntoEditor
                        ? t(lang, 'verifyAppliedToEditor')
                        : t(lang, 'verifyApplyToEditor')}
                    </Button>
                  )}
                  <Button
                    size="small"
                    variant="outlined"
                    startIcon={<DownloadOutlinedIcon fontSize="small" />}
                    onClick={handleDownloadPatched}
                  >
                    {t(lang, 'verifyDownloadPatch')}
                  </Button>
                </Stack>
              </Box>
            </Stack>
          </Alert>
        )}
      </Stack>
    </Paper>
  );
}
