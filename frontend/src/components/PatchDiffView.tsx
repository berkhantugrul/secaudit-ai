import { useState } from 'react';
import Box from '@mui/material/Box';
import Button from '@mui/material/Button';
import Stack from '@mui/material/Stack';
import ToggleButton from '@mui/material/ToggleButton';
import ToggleButtonGroup from '@mui/material/ToggleButtonGroup';
import Typography from '@mui/material/Typography';
import { alpha } from '@mui/material/styles';
import CheckRoundedIcon from '@mui/icons-material/CheckRounded';
import ContentCopyOutlinedIcon from '@mui/icons-material/ContentCopyOutlined';
import { t } from '../i18n/translations';
import { MONO_FONT_FAMILY } from '../theme';
import type { Language } from '../types/api';

type DiffMode = 'side_by_side' | 'unified';

export interface PatchDiffViewProps {
  lang: Language;
  filename: string;
  originalCode: string;
  patchedCode: string;
  unifiedDiff: string;
  patchExplanation: string;
}

export default function PatchDiffView({
  lang,
  filename,
  originalCode,
  patchedCode,
  unifiedDiff,
  patchExplanation,
}: PatchDiffViewProps) {
  const [diffMode, setDiffMode] = useState<DiffMode>('side_by_side');
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(patchedCode);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in insecure contexts
    }
  };

  const diffLines = (unifiedDiff.trim() ? unifiedDiff : t(lang, 'noDiff')).split('\n');

  return (
    <Stack spacing={2}>
      {patchExplanation && (
        <Box>
          <Typography variant="caption" color="text.secondary" fontWeight={600} display="block">
            {t(lang, 'patchNotesLabel')}
          </Typography>
          <Typography variant="body2" sx={{ mt: 0.5 }}>
            {patchExplanation}
          </Typography>
        </Box>
      )}

      <Stack
        direction="row"
        justifyContent="space-between"
        alignItems="center"
        flexWrap="wrap"
        gap={1.25}
      >
        <ToggleButtonGroup
          size="small"
          exclusive
          value={diffMode}
          onChange={(_e, next: DiffMode | null) => {
            if (next) setDiffMode(next);
          }}
        >
          <ToggleButton value="side_by_side">{t(lang, 'viewSideBySide')}</ToggleButton>
          <ToggleButton value="unified">{t(lang, 'viewUnifiedDiff')}</ToggleButton>
        </ToggleButtonGroup>

        <Button
          size="small"
          variant="outlined"
          color={copied ? 'success' : 'primary'}
          startIcon={
            copied ? (
              <CheckRoundedIcon fontSize="small" />
            ) : (
              <ContentCopyOutlinedIcon fontSize="small" />
            )
          }
          onClick={() => void handleCopy()}
        >
          {copied ? t(lang, 'copiedPatchButton') : t(lang, 'copyPatchButton')}
        </Button>
      </Stack>

      {diffMode === 'side_by_side' ? (
        <Box
          sx={{
            display: 'grid',
            gridTemplateColumns: { xs: '1fr', md: '1fr 1fr' },
            gap: 1.5,
          }}
        >
          <CodePanel
            title={t(lang, 'originalCodeLabel', { filename })}
            code={originalCode}
            tint="neutral"
          />
          <CodePanel title={t(lang, 'patchedCodeLabel')} code={patchedCode} tint="success" />
        </Box>
      ) : (
        <Box
          sx={(theme) => ({
            border: `1px solid ${theme.palette.divider}`,
            borderRadius: 2,
            overflow: 'hidden',
          })}
        >
          <Box
            sx={(theme) => ({
              px: 1.75,
              py: 1,
              borderBottom: `1px solid ${theme.palette.divider}`,
              bgcolor:
                theme.palette.mode === 'dark'
                  ? alpha('#FFFFFF', 0.025)
                  : alpha('#0F172A', 0.02),
            })}
          >
            <Typography variant="caption" fontWeight={600} color="text.secondary">
              {t(lang, 'unifiedDiffLabel')}
            </Typography>
          </Box>
          <Box
            sx={{
              overflowX: 'auto',
              py: 1,
              fontFamily: MONO_FONT_FAMILY,
              fontSize: '0.8rem',
              lineHeight: 1.6,
            }}
          >
            {diffLines.map((line, index) => {
              const isAdded = line.startsWith('+') && !line.startsWith('+++');
              const isRemoved = line.startsWith('-') && !line.startsWith('---');
              const isHunk = line.startsWith('@@');

              return (
                <Box
                  key={`${index}-${line.slice(0, 16)}`}
                  component="div"
                  sx={(theme) => ({
                    px: 1.75,
                    whiteSpace: 'pre',
                    bgcolor: isAdded
                      ? alpha(theme.palette.success.main, theme.palette.mode === 'dark' ? 0.16 : 0.1)
                      : isRemoved
                        ? alpha(theme.palette.error.main, theme.palette.mode === 'dark' ? 0.16 : 0.1)
                        : isHunk
                          ? alpha(theme.palette.info.main, theme.palette.mode === 'dark' ? 0.12 : 0.07)
                          : 'transparent',
                    color: isAdded
                      ? theme.palette.success.main
                      : isRemoved
                        ? theme.palette.error.main
                        : isHunk
                          ? theme.palette.info.main
                          : theme.palette.text.primary,
                  })}
                >
                  {line || ' '}
                </Box>
              );
            })}
          </Box>
        </Box>
      )}
    </Stack>
  );
}

interface CodePanelProps {
  title: string;
  code: string;
  tint: 'neutral' | 'success';
}

function CodePanel({ title, code, tint }: CodePanelProps) {
  return (
    <Box
      sx={(theme) => ({
        border: `1px solid ${
          tint === 'success'
            ? alpha(theme.palette.success.main, 0.35)
            : theme.palette.divider
        }`,
        borderRadius: 2,
        overflow: 'hidden',
        minWidth: 0,
      })}
    >
      <Box
        sx={(theme) => ({
          px: 1.75,
          py: 1,
          borderBottom: `1px solid ${theme.palette.divider}`,
          bgcolor:
            tint === 'success'
              ? alpha(theme.palette.success.main, theme.palette.mode === 'dark' ? 0.1 : 0.05)
              : theme.palette.mode === 'dark'
                ? alpha('#FFFFFF', 0.025)
                : alpha('#0F172A', 0.02),
        })}
      >
        <Typography variant="caption" fontWeight={600} color="text.secondary">
          {title}
        </Typography>
      </Box>
      <Box
        component="pre"
        sx={{
          m: 0,
          p: 1.75,
          overflowX: 'auto',
          fontFamily: MONO_FONT_FAMILY,
          fontSize: '0.8rem',
          lineHeight: 1.6,
        }}
      >
        {code}
      </Box>
    </Box>
  );
}
