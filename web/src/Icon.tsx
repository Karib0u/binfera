/**
 * The app's icon set: one 24px grid, one stroke, sized by font-size (1em) and coloured by currentColor.
 * Desktop and phone use the same icon for the same thing; add a name here rather than inline an <svg>.
 */
const PATHS = {
  overview: <><rect x="4" y="4" width="7" height="7" rx="1.5" /><rect x="13" y="4" width="7" height="7" rx="1.5" /><rect x="4" y="13" width="7" height="7" rx="1.5" /><rect x="13" y="13" width="7" height="7" rx="1.5" /></>,
  code: <path d="M8 7l-5 5 5 5M16 7l5 5-5 5M14 4l-4 16" />,
  data: <><ellipse cx="12" cy="6" rx="7" ry="3" /><path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6" /></>,
  agent: <path d="M12 3l1.9 5.1L19 10l-5.1 1.9L12 17l-1.9-5.1L5 10l5.1-1.9L12 3z" />,
  search: <><circle cx="11" cy="11" r="6.5" /><path d="M16 16l4.5 4.5" /></>,
  back: <path d="M15 5l-7 7 7 7" />,
  forward: <path d="M9 5l7 7-7 7" />,
  more: <><circle cx="5" cy="12" r="1.3" /><circle cx="12" cy="12" r="1.3" /><circle cx="19" cy="12" r="1.3" /></>,
  star: <path d="M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8L3.5 9.7l5.9-.9L12 3.5z" />,
  comment: <path d="M5 5h14a1 1 0 011 1v9a1 1 0 01-1 1h-8l-4 3.5V16H5a1 1 0 01-1-1V6a1 1 0 011-1z" />,
  close: <path d="M6 6l12 12M18 6L6 18" />,
  chevronDown: <path d="M6 9l6 6 6-6" />,
  panelLeft: <><rect x="3.5" y="5" width="17" height="14" rx="2" /><path d="M9 5v14" /></>,
  panelRight: <><rect x="3.5" y="5" width="17" height="14" rx="2" /><path d="M15 5v14" /></>,
  filter: <path d="M4 7h16M7 12h10M10 17h4" />,
  alert: <><path d="M12 4l9 16H3l9-16z" /><path d="M12 10v4M12 17.2v.1" /></>,
  info: <><circle cx="12" cy="12" r="8.5" /><path d="M12 11v5M12 8v.1" /></>,
  help: <><circle cx="12" cy="12" r="8.5" /><path d="M9.6 9.5a2.5 2.5 0 014.8 1c0 1.7-2.4 2-2.4 3.5M12 17v.1" /></>,
} as const;

export type IconName = keyof typeof PATHS;

/** Filled names draw their shape solid (a starred star). */
export default function Icon({ name, filled, className, label }: { name: IconName; filled?: boolean; className?: string; label?: string }) {
  return (
    <svg viewBox="0 0 24 24" className={"icon" + (filled || name === "more" ? " filled" : "") + (className ? " " + className : "")}
      aria-hidden={label ? undefined : true} role={label ? "img" : undefined} aria-label={label}>
      {PATHS[name]}
    </svg>
  );
}
