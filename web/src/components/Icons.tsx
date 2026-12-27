import type { ReactNode } from 'react';

interface IconProps {
  size?: number;
  className?: string;
}

/** Stroke icons (24×24, 1.8 stroke, round caps) drawn inline — no icon font,
 *  no external assets, consistent with the calm rounded UI. */
function base(children: ReactNode, { size = 20, className }: IconProps) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
      focusable="false"
    >
      {children}
    </svg>
  );
}

export function LogoMark({ size = 20 }: IconProps) {
  // Eclipse: a ring partly shadowed — the umbra.
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <circle cx="12" cy="12" r="7.5" fill="none" stroke="#fff" strokeWidth="2.4" />
      <circle cx="16.4" cy="8.6" r="5.4" fill="var(--accent)" />
    </svg>
  );
}

export const IconFolder = (p: IconProps) =>
  base(<path d="M3 7.5A1.5 1.5 0 0 1 4.5 6h4l2 2.5h9A1.5 1.5 0 0 1 21 10v7.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5Z" />, p);

export const IconFolderPlus = (p: IconProps) =>
  base(
    <>
      <path d="M3 7.5A1.5 1.5 0 0 1 4.5 6h4l2 2.5h9A1.5 1.5 0 0 1 21 10v7.5a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17.5Z" />
      <path d="M12 11v5M9.5 13.5h5" />
    </>,
    p,
  );

export const IconFile = (p: IconProps) =>
  base(
    <>
      <path d="M6 3h7l5 5v12a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 5 20V4.5A1.5 1.5 0 0 1 6 3Z" />
      <path d="M13 3v5h5" />
    </>,
    p,
  );

export const IconImage = (p: IconProps) =>
  base(
    <>
      <rect x="3.5" y="5" width="17" height="14" rx="2.5" />
      <circle cx="9" cy="10" r="1.6" />
      <path d="m5 17.5 4.5-4 3 2.6 3.2-3.1 3.3 3.2" />
    </>,
    p,
  );

export const IconVideo = (p: IconProps) =>
  base(
    <>
      <rect x="3" y="5.5" width="13" height="13" rx="2.5" />
      <path d="m16 10.5 5-3v9l-5-3" />
    </>,
    p,
  );

export const IconAudio = (p: IconProps) =>
  base(
    <>
      <path d="M9 18.5V6l10-2v11.5" />
      <circle cx="6.5" cy="18.5" r="2.5" />
      <circle cx="16.5" cy="15.5" r="2.5" />
    </>,
    p,
  );

export const IconDoc = (p: IconProps) =>
  base(
    <>
      <path d="M6 3h7l5 5v12a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 5 20V4.5A1.5 1.5 0 0 1 6 3Z" />
      <path d="M13 3v5h5M8.5 13h7M8.5 16.5h7" />
    </>,
    p,
  );

export const IconArchive = (p: IconProps) =>
  base(
    <>
      <rect x="3.5" y="4" width="17" height="4.5" rx="1.5" />
      <path d="M5.5 8.5v10a1.5 1.5 0 0 0 1.5 1.5h10a1.5 1.5 0 0 0 1.5-1.5v-10M10 12.5h4" />
    </>,
    p,
  );

export const IconCode = (p: IconProps) =>
  base(<path d="m8.5 7-5 5 5 5M15.5 7l5 5-5 5" />, p);

export const IconUpload = (p: IconProps) =>
  base(
    <>
      <path d="M12 16V4.5M6.5 10 12 4.5 17.5 10" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </>,
    p,
  );

export const IconDownload = (p: IconProps) =>
  base(
    <>
      <path d="M12 4v11.5M6.5 10.5 12 16l5.5-5.5" />
      <path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2" />
    </>,
    p,
  );

export const IconSearch = (p: IconProps) =>
  base(
    <>
      <circle cx="11" cy="11" r="6.5" />
      <path d="m20 20-3.8-3.8" />
    </>,
    p,
  );

export const IconGrid = (p: IconProps) =>
  base(
    <>
      <rect x="4" y="4" width="7" height="7" rx="2" />
      <rect x="13" y="4" width="7" height="7" rx="2" />
      <rect x="4" y="13" width="7" height="7" rx="2" />
      <rect x="13" y="13" width="7" height="7" rx="2" />
    </>,
    p,
  );

export const IconList = (p: IconProps) =>
  base(<path d="M8.5 6h11M8.5 12h11M8.5 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01" />, p);

export const IconDots = (p: IconProps) =>
  base(
    <>
      <circle cx="12" cy="5" r="1.4" fill="currentColor" stroke="none" />
      <circle cx="12" cy="12" r="1.4" fill="currentColor" stroke="none" />
      <circle cx="12" cy="19" r="1.4" fill="currentColor" stroke="none" />
    </>,
    p,
  );

export const IconShare = (p: IconProps) =>
  base(
    <>
      <circle cx="6" cy="12" r="2.6" />
      <circle cx="17.5" cy="5.5" r="2.6" />
      <circle cx="17.5" cy="18.5" r="2.6" />
      <path d="m8.3 10.8 6.9-4M8.3 13.2l6.9 4" />
    </>,
    p,
  );

export const IconLink = (p: IconProps) =>
  base(
    <>
      <path d="M10 14.5a4.2 4.2 0 0 0 6 0l3-3a4.24 4.24 0 1 0-6-6l-1.5 1.5" />
      <path d="M14 9.5a4.2 4.2 0 0 0-6 0l-3 3a4.24 4.24 0 1 0 6 6L12.5 17" />
    </>,
    p,
  );

export const IconTrash = (p: IconProps) =>
  base(
    <>
      <path d="M4.5 6.5h15M9.5 6V4.5A1.5 1.5 0 0 1 11 3h2a1.5 1.5 0 0 1 1.5 1.5V6M6.5 6.5l.8 12A1.5 1.5 0 0 0 8.8 20h6.4a1.5 1.5 0 0 0 1.5-1.5l.8-12M10 10.5v6M14 10.5v6" />
    </>,
    p,
  );

export const IconPencil = (p: IconProps) =>
  base(
    <>
      <path d="M16.8 4.2a2.1 2.1 0 0 1 3 3L8 19l-4 1 1-4Z" />
      <path d="m14.5 6.5 3 3" />
    </>,
    p,
  );

export const IconMove = (p: IconProps) =>
  base(
    <>
      <path d="M12 3v18M3 12h18M12 3 8.8 6.2M12 3l3.2 3.2M12 21l-3.2-3.2M12 21l3.2-3.2M3 12l3.2-3.2M3 12l3.2 3.2M21 12l-3.2-3.2M21 12l-3.2 3.2" />
    </>,
    p,
  );

export const IconX = (p: IconProps) => base(<path d="M6 6l12 12M18 6 6 18" />, p);

export const IconCheck = (p: IconProps) => base(<path d="m4.5 12.5 5 5 10-11" />, p);

export const IconChevronRight = (p: IconProps) => base(<path d="m9 5 7 7-7 7" />, p);

export const IconLock = (p: IconProps) =>
  base(
    <>
      <rect x="5" y="10.5" width="14" height="9.5" rx="2.5" />
      <path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" />
      <circle cx="12" cy="15.2" r="1.4" fill="currentColor" stroke="none" />
    </>,
    p,
  );

export const IconShield = (p: IconProps) =>
  base(
    <>
      <path d="M12 3 5 5.8v5.4c0 4.6 3 7.7 7 9.3 4-1.6 7-4.7 7-9.3V5.8Z" />
      <path d="m9 11.6 2.2 2.2 4-4.2" />
    </>,
    p,
  );

export const IconKey = (p: IconProps) =>
  base(
    <>
      <circle cx="8" cy="15.5" r="4.5" />
      <path d="m11.2 12.3 8.3-8.3M16 7.5l3 3M13.5 10l2.2 2.2" />
    </>,
    p,
  );

export const IconEye = (p: IconProps) =>
  base(
    <>
      <path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z" />
      <circle cx="12" cy="12" r="3.2" />
    </>,
    p,
  );

export const IconEyeOff = (p: IconProps) =>
  base(
    <>
      <path d="M4 4l16 16M9.9 5.9A9.6 9.6 0 0 1 12 5.5c6 0 9.5 6.5 9.5 6.5a17.6 17.6 0 0 1-3.2 3.9M6 8A16.9 16.9 0 0 0 2.5 12S6 18.5 12 18.5c1.2 0 2.3-.26 3.3-.7" />
      <path d="M9.9 9.9a3.2 3.2 0 0 0 4.2 4.2" />
    </>,
    p,
  );

export const IconCopy = (p: IconProps) =>
  base(
    <>
      <rect x="9" y="9" width="11" height="11" rx="2.5" />
      <path d="M5.5 15H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v.5" />
    </>,
    p,
  );

export const IconSettings = (p: IconProps) =>
  base(
    <>
      <circle cx="12" cy="12" r="3.2" />
      <path d="M12 2.8v3M12 18.2v3M2.8 12h3M18.2 12h3M5.5 5.5l2.1 2.1M16.4 16.4l2.1 2.1M18.5 5.5l-2.1 2.1M7.6 16.4l-2.1 2.1" />
    </>,
    p,
  );

export const IconActivity = (p: IconProps) =>
  base(<path d="M3.5 12h4l2.5-6.5 4 13L16.5 12h4" />, p);

export const IconLogout = (p: IconProps) =>
  base(
    <>
      <path d="M9 20.5H6.5a2 2 0 0 1-2-2v-13a2 2 0 0 1 2-2H9" />
      <path d="m15.5 16 4-4-4-4M19.5 12H9.5" />
    </>,
    p,
  );

export const IconSun = (p: IconProps) =>
  base(
    <>
      <circle cx="12" cy="12" r="4" />
      <path d="M12 2.5v2.4M12 19.1v2.4M2.5 12h2.4M19.1 12h2.4M5 5l1.7 1.7M17.3 17.3 19 19M19 5l-1.7 1.7M6.7 17.3 5 19" />
    </>,
    p,
  );

export const IconMoon = (p: IconProps) =>
  base(<path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5Z" />, p);

export const IconAlert = (p: IconProps) =>
  base(
    <>
      <path d="M12 4 2.8 20h18.4Z" />
      <path d="M12 10v4.5M12 17.2h.01" />
    </>,
    p,
  );

export const IconInfo = (p: IconProps) =>
  base(
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 11v5.5M12 7.6h.01" />
    </>,
    p,
  );

export const IconClock = (p: IconProps) =>
  base(
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3.5 2" />
    </>,
    p,
  );

export const IconRefresh = (p: IconProps) =>
  base(
    <>
      <path d="M20 12a8 8 0 1 1-2.3-5.6M20 3.5v4h-4" />
    </>,
    p,
  );

export const IconMonitor = (p: IconProps) =>
  base(
    <>
      <rect x="3" y="4.5" width="18" height="12.5" rx="2.5" />
      <path d="M9 20.5h6M12 17v3.5" />
    </>,
    p,
  );

export const IconPhone = (p: IconProps) =>
  base(
    <>
      <rect x="7" y="2.5" width="10" height="19" rx="2.5" />
      <path d="M11 18.5h2" />
    </>,
    p,
  );

export const IconSort = (p: IconProps) =>
  base(<path d="M8 5v13M8 18l-3.5-3.5M8 18l3.5-3.5M16 19V6M16 6l-3.5 3.5M16 6l3.5 3.5" />, p);
