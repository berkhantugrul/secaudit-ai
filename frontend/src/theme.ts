import { alpha, createTheme, type PaletteMode, type Theme } from '@mui/material/styles';

export type ThemeMode = PaletteMode;

export const MONO_FONT_FAMILY =
  "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace";

const SANS_FONT_FAMILY =
  "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif";

export function createAppTheme(mode: ThemeMode): Theme {
  const isDark = mode === 'dark';

  const canvas = isDark ? '#0F0F10' : '#F8FAFC';
  const paper = isDark ? '#18181B' : '#FFFFFF';
  const inputBg = isDark ? '#141416' : '#FFFFFF';
  const subtleBorder = isDark ? '#2A2A2E' : '#E2E8F0';
  const primaryMain = isDark ? '#E4E4E7' : '#1D4ED8';
  const primaryContrast = isDark ? '#0F0F10' : '#FFFFFF';
  const textPrimary = isDark ? '#F4F4F5' : '#0F172A';
  const textSecondary = isDark ? '#A1A1AA' : '#475569';

  return createTheme({
    palette: {
      mode,
      primary: {
        main: primaryMain,
        contrastText: primaryContrast,
      },
      background: {
        default: canvas,
        paper,
      },
      divider: subtleBorder,
      text: {
        primary: textPrimary,
        secondary: textSecondary,
      },
      success: {
        main: isDark ? '#34D399' : '#15803D',
      },
      warning: {
        main: isDark ? '#FBBF24' : '#B45309',
      },
      error: {
        main: isDark ? '#F87171' : '#DC2626',
      },
      info: {
        main: isDark ? '#38BDF8' : '#0284C7',
      },
    },
    shape: {
      borderRadius: 10,
    },
    typography: {
      fontFamily: SANS_FONT_FAMILY,
      h5: {
        fontWeight: 600,
        letterSpacing: '-0.02em',
      },
      h6: {
        fontWeight: 600,
        letterSpacing: '-0.015em',
      },
      subtitle1: {
        fontWeight: 600,
      },
      subtitle2: {
        fontWeight: 600,
      },
      body2: {
        lineHeight: 1.6,
      },
      button: {
        textTransform: 'none',
        fontWeight: 500,
      },
    },
    components: {
      MuiCssBaseline: {
        styleOverrides: {
          body: {
            backgroundColor: canvas,
            color: textPrimary,
            WebkitFontSmoothing: 'antialiased',
            MozOsxFontSmoothing: 'grayscale',
          },
          'input:-webkit-autofill, input:-webkit-autofill:hover, input:-webkit-autofill:focus, input:-webkit-autofill:active':
            {
              WebkitBoxShadow: `0 0 0 1000px ${inputBg} inset !important`,
              WebkitTextFillColor: `${textPrimary} !important`,
              caretColor: textPrimary,
              borderRadius: 'inherit',
              transition: 'background-color 9999s ease-in-out 0s',
            },
          code: {
            fontFamily: MONO_FONT_FAMILY,
          },
          pre: {
            fontFamily: MONO_FONT_FAMILY,
          },
        },
      },
      MuiPaper: {
        defaultProps: {
          elevation: 0,
        },
        styleOverrides: {
          root: {
            backgroundImage: 'none',
          },
          outlined: {
            borderColor: subtleBorder,
          },
        },
      },
      MuiCard: {
        defaultProps: {
          elevation: 0,
          variant: 'outlined',
        },
        styleOverrides: {
          root: {
            border: `1px solid ${subtleBorder}`,
            backgroundImage: 'none',
          },
        },
      },
      MuiDrawer: {
        styleOverrides: {
          paper: {
            backgroundColor: paper,
            borderRight: `1px solid ${subtleBorder}`,
          },
        },
      },
      MuiButton: {
        defaultProps: {
          disableElevation: true,
        },
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 500,
            borderRadius: 8,
          },
        },
      },
      MuiToggleButton: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 500,
            borderColor: subtleBorder,
            color: textSecondary,
            '&.Mui-selected': {
              color: primaryMain,
              backgroundColor: alpha(primaryMain, isDark ? 0.16 : 0.08),
              borderColor: alpha(primaryMain, isDark ? 0.45 : 0.35),
              '&:hover': {
                backgroundColor: alpha(primaryMain, isDark ? 0.24 : 0.14),
              },
            },
          },
        },
      },
      MuiChip: {
        styleOverrides: {
          root: {
            fontWeight: 500,
            borderRadius: 8,
          },
          sizeSmall: {
            height: 24,
            fontSize: '0.75rem',
          },
        },
      },
      MuiAlert: {
        styleOverrides: {
          root: {
            borderRadius: 10,
            border: `1px solid ${subtleBorder}`,
            alignItems: 'flex-start',
          },
          standardError: {
            borderColor: alpha(isDark ? '#F87171' : '#DC2626', 0.35),
          },
          standardWarning: {
            borderColor: alpha(isDark ? '#FBBF24' : '#B45309', 0.35),
          },
          standardSuccess: {
            borderColor: alpha(isDark ? '#34D399' : '#15803D', 0.35),
          },
          standardInfo: {
            borderColor: alpha(isDark ? '#38BDF8' : '#0284C7', 0.35),
          },
        },
      },
      MuiAccordion: {
        defaultProps: {
          disableGutters: true,
          elevation: 0,
        },
        styleOverrides: {
          root: {
            border: `1px solid ${subtleBorder}`,
            borderRadius: '10px !important',
            overflow: 'hidden',
            '&::before': {
              display: 'none',
            },
          },
        },
      },
      MuiTabs: {
        styleOverrides: {
          root: {
            minHeight: 42,
          },
          indicator: {
            height: 2,
            borderRadius: 2,
          },
        },
      },
      MuiTab: {
        styleOverrides: {
          root: {
            textTransform: 'none',
            fontWeight: 500,
            minHeight: 42,
          },
        },
      },
      MuiOutlinedInput: {
        styleOverrides: {
          root: {
            borderRadius: 8,
            backgroundColor: inputBg,
            '& .MuiOutlinedInput-notchedOutline': {
              borderColor: subtleBorder,
            },
            '&:hover .MuiOutlinedInput-notchedOutline': {
              borderColor: alpha(textSecondary, 0.55),
            },
            '& input:-webkit-autofill, & input:-webkit-autofill:hover, & input:-webkit-autofill:focus':
              {
                WebkitBoxShadow: `0 0 0 1000px ${inputBg} inset !important`,
                WebkitTextFillColor: `${textPrimary} !important`,
                caretColor: textPrimary,
                borderRadius: 8,
                transition: 'background-color 9999s ease-in-out 0s',
              },
          },
        },
      },
      MuiTableCell: {
        styleOverrides: {
          root: {
            borderColor: subtleBorder,
          },
          head: {
            fontWeight: 600,
            color: textSecondary,
            backgroundColor: isDark ? alpha('#FFFFFF', 0.02) : alpha('#0F172A', 0.02),
          },
        },
      },
    },
  });
}
