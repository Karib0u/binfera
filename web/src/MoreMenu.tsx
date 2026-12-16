import { Fragment, useRef, useState } from "react";
import Sheet from "./Sheet";
import Icon from "./Icon";
import { useMobile } from "./workspace/useMobile";
import { moveInMenu, openOnArrow, useMenu } from "./menu";

/** One menu row. `hint` is its shortcut; rows with a different `group` than the previous row start after a divider. */
export interface MenuItem { label: string; onClick: () => void; disabled?: boolean; hint?: string; group?: string }

/** The ⋯ button and its menu: a bottom sheet on a phone, a drop-down on a desktop. */
export default function MoreMenu({ items, label = "More actions" }: { items: MenuItem[]; label?: string }) {
  const [open, setOpen] = useState(false);
  const mobile = useMobile();
  const box = useRef<HTMLDivElement>(null), trigger = useRef<HTMLButtonElement>(null), menu = useRef<HTMLDivElement>(null);
  // A phone's sheet is a dialog with its own keys; the drop-down needs the menu's.
  useMenu(open, setOpen, box, trigger, menu, !mobile);
  const choose = (it: MenuItem) => () => { trigger.current?.focus(); setOpen(false); it.onClick(); };
  const list = (className: string) => (
    <div className={className} role="menu" aria-label={label} ref={menu} onKeyDown={moveInMenu}>
      {items.map((it, i) => (
        <Fragment key={it.label}>
          {i > 0 && it.group !== items[i - 1].group && <hr className="menu-sep" role="separator" />}
          <button role="menuitem" disabled={it.disabled} onClick={choose(it)} aria-label={it.hint ? it.label : undefined}>
            <span>{it.label}</span>{it.hint && !mobile && <kbd className="menu-hint" aria-hidden>{it.hint}</kbd>}
          </button>
        </Fragment>
      ))}
    </div>
  );
  return (
    <div className="more-menu" ref={box}>
      <button ref={trigger} className="m-icon" aria-label={label} title={label} aria-haspopup="menu" aria-expanded={open} onClick={() => setOpen(!open)} onKeyDown={openOnArrow(open, setOpen)}>
        <Icon name="more" />
      </button>
      {open && mobile && <Sheet onClose={() => setOpen(false)}>{list("sheet-menu")}</Sheet>}
      {open && !mobile && list("more-sheet")}
    </div>
  );
}
