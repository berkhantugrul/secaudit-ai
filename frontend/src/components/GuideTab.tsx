import { useState, type ReactNode } from 'react';
import Accordion from '@mui/material/Accordion';
import AccordionDetails from '@mui/material/AccordionDetails';
import AccordionSummary from '@mui/material/AccordionSummary';
import Box from '@mui/material/Box';
import Divider from '@mui/material/Divider';
import Stack from '@mui/material/Stack';
import Typography from '@mui/material/Typography';
import { alpha } from '@mui/material/styles';
import ExpandMoreIcon from '@mui/icons-material/ExpandMore';
import GppGoodOutlinedIcon from '@mui/icons-material/GppGoodOutlined';
import PlayCircleOutlineIcon from '@mui/icons-material/PlayCircleOutline';
import SecurityOutlinedIcon from '@mui/icons-material/SecurityOutlined';
import { GUIDE_SECTIONS, type GuideSection, t } from '../i18n/translations';
import type { Language } from '../types/api';

export interface GuideTabProps {
  lang: Language;
}

const SECTION_ICONS: Record<GuideSection['id'], ReactNode> = {
  overview: <SecurityOutlinedIcon fontSize="small" color="primary" />,
  guardrails: <GppGoodOutlinedIcon fontSize="small" color="primary" />,
  walkthrough: <PlayCircleOutlineIcon fontSize="small" color="primary" />,
};

export function GuideTab({ lang }: GuideTabProps) {
  const sections = GUIDE_SECTIONS[lang] ?? GUIDE_SECTIONS.en;
  const [expanded, setExpanded] = useState<Record<GuideSection['id'], boolean>>({
    overview: true,
    guardrails: false,
    walkthrough: false,
  });

  const handleToggle = (sectionId: GuideSection['id']) => {
    setExpanded((prev) => ({
      ...prev,
      [sectionId]: !prev[sectionId],
    }));
  };

  return (
    <Stack spacing={2.5}>
      <Box>
        <Typography variant="h6" component="h2" sx={{ mb: 0.5 }}>
          {t(lang, 'guideTitle')}
        </Typography>
        <Typography variant="body2" color="text.secondary">
          {t(lang, 'guideSubtitle')}
        </Typography>
      </Box>

      <Stack spacing={1.5}>
        {sections.map((section) => {
          const isOpen = expanded[section.id];
          return (
            <Accordion
              key={section.id}
              expanded={isOpen}
              onChange={() => handleToggle(section.id)}
              sx={{ bgcolor: 'background.paper' }}
            >
              <AccordionSummary
                expandIcon={<ExpandMoreIcon fontSize="small" />}
                aria-controls={`guide-${section.id}-content`}
                id={`guide-${section.id}-header`}
                sx={{
                  px: 2.25,
                  py: 0.5,
                  '& .MuiAccordionSummary-content': {
                    my: 1.25,
                    alignItems: 'center',
                    gap: 1.25,
                  },
                }}
              >
                {SECTION_ICONS[section.id]}
                <Typography variant="subtitle1" sx={{ fontSize: '0.95rem' }}>
                  {section.title}
                </Typography>
              </AccordionSummary>

              <AccordionDetails sx={{ px: 2.25, pt: 0, pb: 2.25 }}>
                <Divider sx={{ mb: 1.75 }} />
                <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
                  {section.intro}
                </Typography>

                <Stack spacing={1.25}>
                  {section.items.map((item) => (
                    <Box
                      key={item.label}
                      sx={(theme) => ({
                        px: 1.75,
                        py: 1.25,
                        borderRadius: 1.5,
                        border: `1px solid ${theme.palette.divider}`,
                        bgcolor:
                          theme.palette.mode === 'dark'
                            ? alpha(theme.palette.common.white, 0.02)
                            : alpha(theme.palette.primary.main, 0.02),
                      })}
                    >
                      <Typography variant="subtitle2" sx={{ fontSize: '0.86rem', mb: 0.25 }}>
                        {item.label}
                      </Typography>
                      <Typography variant="body2" color="text.secondary" sx={{ fontSize: '0.84rem' }}>
                        {item.description}
                      </Typography>
                    </Box>
                  ))}
                </Stack>
              </AccordionDetails>
            </Accordion>
          );
        })}
      </Stack>
    </Stack>
  );
}

export default GuideTab;
