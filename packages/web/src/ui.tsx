import { useEffect, useId, useRef, useState } from "react";
import type { ReactNode, RefObject, SyntheticEvent } from "react";
import { Link, useBlocker } from "react-router";

import type { ValueFieldType } from "@kryptex/contracts/payloads";
import { formatExactTime, formatTimeLeft, isMultilineField, isSensitiveField } from "./format";
import type { FragmentCapture } from "./fragment";
import { isValidCrockfordFactor, normalizeCrockfordFactor, type PassphraseStrength } from "./validation";

export type Protection = "second-key" | "link-only" | "passphrase";
export type OperationState = "idle" | "working" | "waiting" | "unknown" | "unavailable" | "rate_limited" | "done";
export type Tone = "quiet" | "success" | "warning" | "danger";

export interface ShareArtifact {
  readonly channel: string;
  readonly id: string;
  /** Label for an action opening this artifact in a new tab. Only set it on links the owner keeps. */
  readonly openLabel?: string;
  readonly required: boolean;
  /** Offer the system share sheet. Only for links meant for the other person, never for the second key. */
  readonly shareable?: boolean;
  /** Overrides the default saved-confirmation wording. */
  readonly savedLabel?: string;
  readonly title: string;
  readonly value: string;
}

export function useNowSeconds(): number {
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1_000));
  useEffect(() => {
    const timer = window.setInterval(() => { setNow(Math.floor(Date.now() / 1_000)); }, 30_000);
    return () => { window.clearInterval(timer); };
  }, []);
  return now;
}

type CopyState = "idle" | "copied" | "manual";

function useCopy(): { readonly copy: (value: string) => void; readonly state: CopyState } {
  const [state, setState] = useState<CopyState>("idle");
  const timer = useRef<number | null>(null);
  useEffect(() => () => { if (timer.current !== null) window.clearTimeout(timer.current); }, []);
  function copy(value: string): void {
    function copied(): void {
      setState("copied");
      if (timer.current !== null) window.clearTimeout(timer.current);
      timer.current = window.setTimeout(() => { setState("idle"); }, 4_000);
    }
    try {
      void navigator.clipboard.writeText(value).then(copied).catch(() => { setState("manual"); });
    } catch {
      setState("manual");
    }
  }
  return { copy, state };
}

/**
 * `arrive` marks a view that replaces the one the person acted on (a created link, an opened secret).
 * The scroll position of the old view would otherwise drop them mid-page, so it scrolls to the top
 * and moves focus to the heading for screen readers.
 */
export function PageIntro({ title, step, children, arrive = false }: { readonly title: string; readonly step?: string; readonly children: ReactNode; readonly arrive?: boolean }) {
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    if (!arrive) return;
    window.scrollTo(0, 0);
    heading.current?.focus({ preventScroll: true });
  }, [arrive]);
  return <header className="page-intro">
    {step === undefined ? null : <p className="eyebrow">{step}</p>}
    <h1 ref={heading} tabIndex={arrive ? -1 : undefined}>{title}</h1>
    <div>{children}</div>
  </header>;
}

export function InfoSection({ title, children }: { readonly title: string; readonly children: ReactNode }) {
  return <section className="info-section"><h2>{title}</h2>{children}</section>;
}

export function StatusMessage({ tone = "quiet", children }: { readonly tone?: Tone; readonly children: ReactNode }) {
  return <p className={`status-message status-message--${tone}`} role={tone === "danger" ? "alert" : "status"}>{children}</p>;
}

/** Quiet, non-alarming counterpart to StatusMessage: for counters and formatting help. */
export function FieldHint({ children }: { readonly children: ReactNode }) {
  return <span className="field-hint">{children}</span>;
}

export function AmbiguousNotice({ children }: { readonly children: ReactNode }) {
  return <Notice alert><strong>We could not confirm the result.</strong><div>{children}</div></Notice>;
}

export function ExpiryNote({ expiresAt, label = "Expires" }: { readonly expiresAt: number; readonly label?: string }) {
  const now = useNowSeconds();
  return <p className="expiry-note"><span>{label}</span><strong>{formatTimeLeft(expiresAt, now)}</strong><span className="mono">{formatExactTime(expiresAt)}</span></p>;
}

export function PolicySummary({ items, action }: { readonly items: readonly string[]; readonly action?: ReactNode }) {
  return <div className="policy-summary">
    <div><p className="eyebrow">Summary</p><ul>{items.map((item) => <li key={item}>{item}</li>)}</ul></div>
    {action}
  </div>;
}

export function AdvancedDisclosure({ summary, children }: { readonly summary: string; readonly children: ReactNode }) {
  return <details className="advanced"><summary>{summary}</summary><div>{children}</div></details>;
}

export function StatusSheet({ rows }: { readonly rows: readonly { readonly label: string; readonly value: ReactNode }[] }) {
  return <dl className="status-sheet">{rows.map((row) => <div key={row.label}><dt>{row.label}</dt><dd>{row.value}</dd></div>)}</dl>;
}

export function ProtectionOptions({ value, onChange }: { readonly value: Protection; readonly onChange: (value: Protection) => void }) {
  return <fieldset className="option-list">
    <legend>Extra protection</legend>
    <label>
      <input checked={value === "second-key"} name="protection" onChange={() => { onChange("second-key"); }} type="radio" />
      <span>
        <strong>Second key (recommended)</strong>
        <small>Kryptex makes a short key that is also needed to open it. Send the key a different way than the link, for example in a call or in person. Two apps on the same device or account may not be independent of each other.</small>
      </span>
    </label>
    <label>
      <input checked={value === "passphrase"} name="protection" onChange={() => { onChange("passphrase"); }} type="radio" />
      <span>
        <strong>Passphrase</strong>
        <small>You pick a passphrase and tell the other person yourself, not in the same message as the link. Argon2id makes every guess slow, but a weak passphrase can still be guessed.</small>
      </span>
    </label>
    <label>
      <input checked={value === "link-only"} name="protection" onChange={() => { onChange("link-only"); }} type="radio" />
      <span>
        <strong>Link only</strong>
        <small>Nothing else is needed. The link works like a key (a bearer credential): anyone who has it can open it.</small>
      </span>
    </label>
  </fieldset>;
}

export function PassphraseFields({ passphrase, confirmation, onPassphrase, onConfirmation, message, strength, valid }: { readonly passphrase: string; readonly confirmation: string; readonly onPassphrase: (value: string) => void; readonly onConfirmation: (value: string) => void; readonly message: string; readonly strength: PassphraseStrength; readonly valid: boolean }) {
  const touched = passphrase.length > 0 || confirmation.length > 0;
  return <div className="passphrase-fields">
    <label>
      <span>Passphrase</span>
      <input autoComplete="off" onChange={(event) => { onPassphrase(event.currentTarget.value); }} spellCheck={false} type="password" value={passphrase} />
    </label>
    <label>
      <span>Repeat passphrase</span>
      <input autoComplete="off" onChange={(event) => { onConfirmation(event.currentTarget.value); }} spellCheck={false} type="password" value={confirmation} />
    </label>
    {!touched ? <FieldHint>At least 8 characters. The other person needs it too, so plan how you will tell them.</FieldHint>
      : valid && strength === "weak" ? <StatusMessage tone="warning">{message}</StatusMessage>
        : valid ? <StatusMessage tone="success">{message}</StatusMessage>
          : <FieldHint>{message}</FieldHint>}
  </div>;
}

/** Second keys are dictated and pasted between humans, so spacing must not decide whether they work. */
function compactFactor(value: string): string {
  return value.replaceAll(/\s+/gu, "");
}

export function normalizedFactorInput(mode: 0 | 1 | 2, value: string): string {
  if (mode !== 2) return value;
  const compact = compactFactor(value);
  return normalizeCrockfordFactor(compact) ?? compact;
}

/**
 * Recipient-side factor entry. The second key is dictated or pasted between humans,
 * so it forgives case, spacing, and the Crockford look-alikes before decoding.
 */
export function FactorInput({ mode, value, onChange }: { readonly mode: 1 | 2; readonly value: string; readonly onChange: (value: string) => void }) {
  if (mode === 1) {
    return <div className="field-block">
      <label><span>Passphrase</span><input autoCapitalize="off" autoComplete="off" autoCorrect="off" autoFocus enterKeyHint="go" onChange={(event) => { onChange(event.currentTarget.value); }} spellCheck={false} type="password" value={value} /></label>
      <FieldHint>The person who sent you the link picked this passphrase. They should tell you separately, not in the same message as the link.</FieldHint>
    </div>;
  }
  const compact = compactFactor(value);
  const recognized = compact.length > 0 && isValidCrockfordFactor(compact);
  return <div className="field-block">
    <label><span>Second key</span><input autoCapitalize="characters" autoComplete="off" autoCorrect="off" autoFocus className="mono" enterKeyHint="go" onChange={(event) => { onChange(event.currentTarget.value); }} placeholder="XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX" spellCheck={false} type="text" value={value} /></label>
    {compact.length === 0
      ? <FieldHint>The person who sent you the link should give you this key a different way, for example in a call. Capitals, spaces and dashes do not matter.</FieldHint>
      : recognized ? <span className="field-hint field-hint--good">This looks like a whole key. You will find out if it is the right one when you open.</span>
        : compact.replaceAll("-", "").length >= 26
          ? <FieldHint>Something in this key cannot be right. Check each character against the key you were given.</FieldHint>
          : <FieldHint>Not complete yet. A key has 26 characters, usually in five groups.</FieldHint>}
  </div>;
}

function SplitSeal({ joined }: { readonly joined: boolean }) {
  return <span aria-hidden="true" className={joined ? "share-seal share-seal--joined" : "share-seal"}><span /><span /></span>;
}

/** The system share sheet hands the link to an app the person picks, like a paste would. Kryptex sees nothing. */
function canShare(): boolean {
  return typeof navigator !== "undefined" && "share" in navigator;
}

function ShareRow({ artifact, saved, onSaved }: { readonly artifact: ShareArtifact; readonly saved: boolean; readonly onSaved: (value: boolean) => void }) {
  const clipboard = useCopy();
  const [shareAvailable] = useState(canShare);
  function share(): void {
    navigator.share({ url: artifact.value }).then(() => { onSaved(true); }).catch(() => undefined);
  }
  return <li className={saved ? "share-row share-row--saved" : "share-row"}>
    <div className="share-row__head">
      <strong>{artifact.title}</strong>
      {artifact.required ? <span className="badge badge--required">Required</span> : <span className="badge">Optional</span>}
    </div>
    <p className="share-row__channel">{artifact.channel}</p>
    <div className="share-row__value">
      <code className="mono">{artifact.value}</code>
      <button className="secondary-button" onClick={() => { clipboard.copy(artifact.value); }} type="button">{clipboard.state === "copied" ? "Copied" : "Copy"}</button>
      {artifact.shareable === true && shareAvailable
        ? <button className="secondary-button" onClick={share} type="button">Share</button>
        : null}
      {artifact.openLabel === undefined
        ? null
        : <a className="secondary-button" href={artifact.value} rel="noopener noreferrer" target="_blank">{artifact.openLabel}</a>}
    </div>
    {clipboard.state === "manual"
      ? <label className="field-block manual-copy">
        <span>Copying did not work. Select the text and copy it yourself.</span>
        <input className="mono" onFocus={(event) => { event.currentTarget.select(); }} readOnly value={artifact.value} />
      </label>
      : null}
    <label className="check-label">
      <input checked={saved} onChange={(event) => { onSaved(event.currentTarget.checked); }} type="checkbox" />
      <span>{artifact.savedLabel ?? (artifact.required ? "Saved" : "Saved or not needed")}</span>
    </label>
    <span aria-live="polite" className="sr-only">{clipboard.state === "copied" ? `${artifact.title} copied to clipboard.` : ""}</span>
  </li>;
}

export function ShareSlip({ title, note, artifacts, saved, onSaved, children }: { readonly title: string; readonly note?: ReactNode; readonly artifacts: readonly ShareArtifact[]; readonly saved: Readonly<Record<string, boolean>>; readonly onSaved: (id: string, value: boolean) => void; readonly children?: ReactNode }) {
  const stored = artifacts.filter((artifact) => saved[artifact.id] === true).length;
  const complete = stored === artifacts.length;
  return <section aria-labelledby="share-slip-title" className="share-slip">
    <header>
      <SplitSeal joined={complete} />
      <div>
        <p className="eyebrow">Ready to share</p>
        <h2 id="share-slip-title">{title}</h2>
      </div>
    </header>
    <div className="share-slip__lead">
      <p>Save each part before you leave this page. Kryptex keeps no copy, so it cannot show them again.</p>
      {note}
    </div>
    <ol className="share-slip__rows">
      {artifacts.map((artifact) => <ShareRow artifact={artifact} key={artifact.id} onSaved={(value) => { onSaved(artifact.id, value); }} saved={saved[artifact.id] ?? false} />)}
    </ol>
    <footer className="share-slip__footer">
      <p className={complete ? "share-slip__progress share-slip__progress--complete" : "share-slip__progress"}>
        <span aria-live="polite">{stored} of {artifacts.length} parts saved</span>
      </p>
      {complete ? children : null}
    </footer>
  </section>;
}

/**
 * Single-line secret entry, masked until the person asks to see it. The toggle never leaves this component, and the
 * input refuses autocomplete, autocorrect and spellcheck in both states, so showing it cannot send or rewrite the value.
 * The button sits outside the label so its text does not become part of the input's accessible name.
 */
export function SecretInput({ label, subject, value, onChange, disabled = false }: { readonly label: string; readonly subject: string; readonly value: string; readonly onChange: (value: string) => void; readonly disabled?: boolean }) {
  const [revealed, setRevealed] = useState(false);
  const inputId = useId();
  const action = revealed ? "Hide" : "Show";
  return <div className="secret-input">
    <label>
      <span>{label}</span>
      <input autoCapitalize="off" autoComplete="off" autoCorrect="off" className="mono" disabled={disabled} id={inputId} onChange={(event) => { onChange(event.currentTarget.value); }} spellCheck={false} type={revealed ? "text" : "password"} value={value} />
    </label>
    <button aria-controls={inputId} aria-label={`${action} ${subject}`} className="quiet-button" onClick={() => { setRevealed((current) => !current); }} type="button">{action}</button>
  </div>;
}

/** Entry for one value of a given type, shared by the send and answer pages so both treat each type the same way. */
export function ValueInput({ type, label, subject, value, onChange, disabled = false }: { readonly type: ValueFieldType; readonly label: string; readonly subject: string; readonly value: string; readonly onChange: (value: string) => void; readonly disabled?: boolean }) {
  if (type === "secret") return <SecretInput disabled={disabled} label={label} onChange={onChange} subject={subject} value={value} />;
  const sensitive = isSensitiveField(type);
  return <label>
    <span>{label}</span>
    {isMultilineField(type)
      ? <textarea autoCapitalize={sensitive ? "off" : undefined} autoComplete="off" autoCorrect={sensitive ? "off" : undefined} disabled={disabled} onChange={(event) => { onChange(event.currentTarget.value); }} rows={4} spellCheck={!sensitive} value={value} />
      : <input autoComplete="off" disabled={disabled} onChange={(event) => { onChange(event.currentTarget.value); }} spellCheck type="text" value={value} />}
  </label>;
}

export function SecretField({ label, value, codeLike = true }: { readonly label: string; readonly value: string; readonly codeLike?: boolean }) {
  const [revealed, setRevealed] = useState(false);
  const clipboard = useCopy();
  return <div className="secret-output">
    <div className="secret-output__head">
      <strong>{label}</strong>
      <div className="secret-output__actions">
        <button className="secondary-button" onClick={() => { setRevealed((current) => !current); }} type="button">{revealed ? "Hide" : "Show"}</button>
        <button className="secondary-button" onClick={() => { clipboard.copy(value); }} type="button">{clipboard.state === "copied" ? "Copied" : "Copy"}</button>
      </div>
    </div>
    {revealed
      ? <>
        <output className={codeLike ? "mono" : undefined}>{value}</output>
        {clipboard.state === "manual"
          ? <label className="field-block manual-copy">
            <span>Copying did not work. Select the text and copy it yourself.</span>
            <input className={codeLike ? "mono" : undefined} onFocus={(event) => { event.currentTarget.select(); }} readOnly value={value} />
          </label>
          : null}
      </>
      : <>
        <span aria-hidden="true" className="concealed">•••• •••• ••••</span>
        {clipboard.state === "manual" ? <p className="field-hint">Copying did not work. Press Show, then select the text and copy it yourself.</p> : null}
      </>}
    <span aria-live="polite" className="sr-only">{clipboard.state === "copied" ? `${label} copied.` : clipboard.state === "manual" ? "Automatic copy failed." : ""}</span>
  </div>;
}

export function FragmentNotice({ capture }: { readonly capture: FragmentCapture }) {
  return capture.hadFragment && capture.fragmentBytes !== null
    ? <p className="fragment-notice">Reloading this page will not work. To come back, open the original link again.</p>
    : <StatusMessage tone="warning">This link is incomplete, or the page was reloaded. Open the original link again, with everything after the <span className="mono">#</span>.</StatusMessage>;
}

/**
 * Replaces a whole link page when the part after `#` is missing or cannot be read, so the heading
 * does not promise a secret or a request that this page cannot reach.
 */
export function LinkProblem({ capture, flow }: { readonly capture: FragmentCapture; readonly flow: string }) {
  const missing = capture.fragmentBytes === null;
  return <div className="task-page task-page--narrow">
    <PageIntro title={missing ? "This link is incomplete" : "This link does not work"}>
      {missing
        ? <p>{capture.hadFragment ? "The page was reloaded, and the private part of the link is not kept. " : ""}Open the original link again, with everything after the <span className="mono">#</span>. Some apps cut that part off, so copy the whole link if you can.</p>
        : <p>Check that you have the whole {flow}, or ask for it again. Some apps cut off the part after the <span className="mono">#</span>.</p>}
    </PageIntro>
    <Link className="secondary-button" to="/">Back to the start</Link>
  </div>;
}

/**
 * An alert answers something the person just did and needs them to act, so it takes focus and comes
 * into view on a phone. A status notice can appear on its own, so it never moves focus.
 */
function Notice({ alert, children }: { readonly alert: boolean; readonly children: ReactNode }) {
  const notice = useRef<HTMLDivElement>(null);
  useEffect(() => { if (alert) notice.current?.focus(); }, [alert]);
  return <div className="operation-notice" ref={notice} role={alert ? "alert" : "status"} tabIndex={alert ? -1 : undefined}>{children}</div>;
}

const UNAVAILABLE_NOTICE = {
  answer: { detail: "Wait a moment, then send the same answer again. If it keeps failing, ask for a new link.", title: "Kryptex did not accept the answer." },
  create: { detail: "Kryptex could not create it. What you wrote is still on this page. Try again in a moment.", title: "Nothing was created." },
  open: { detail: "It may have expired, been used up or revoked, or be incomplete. A wrong passphrase or second key looks the same. Kryptex does not say which, on purpose.", title: "This link does not work." },
  seal: { detail: "Nothing was sent. Check the answers for damaged characters, then try again.", title: "The answer could not be encrypted." }
} as const;

/** `action` words the unavailable state: only opening a link can show that the link itself does not work. */
export function OperationNotice({ state, retry, action = "open" }: { readonly state: OperationState; readonly retry?: () => void; readonly action?: keyof typeof UNAVAILABLE_NOTICE }) {
  if (state === "waiting") {
    return <Notice alert={false} key="waiting">
      <strong>No answer yet.</strong>
      <p>Nobody has answered so far. Check again later.</p>
      {retry === undefined ? null : <button className="secondary-button" onClick={retry} type="button">Check again</button>}
    </Notice>;
  }
  if (state === "unknown") {
    return <Notice alert key="unknown">
      <strong>We could not confirm the result.</strong>
      <p>It may have gone through anyway. Check before you try again, so you do not repeat it.</p>
      {retry === undefined ? null : <button className="secondary-button" onClick={retry} type="button">Check again</button>}
    </Notice>;
  }
  if (state === "unavailable") {
    return <Notice alert key="unavailable">
      <strong>{UNAVAILABLE_NOTICE[action].title}</strong>
      <p>{UNAVAILABLE_NOTICE[action].detail}</p>
    </Notice>;
  }
  if (state === "rate_limited") {
    return <Notice alert key="rate_limited">
      <strong>Too many tries.</strong>
      <p>After each wrong passphrase or second key, the wait before the next try gets longer, up to an hour for a passphrase. Wait a while, then try again.</p>
    </Notice>;
  }
  return null;
}

export function ConfirmDialog({ open, title, description, confirmLabel, onCancel, onConfirm, restoreFocus }: { readonly open: boolean; readonly title: string; readonly description: string; readonly confirmLabel: string; readonly onCancel: () => void; readonly onConfirm: () => void; readonly restoreFocus: RefObject<HTMLButtonElement | null> }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const [confirmation, setConfirmation] = useState("");
  const matches = confirmation.trim().toUpperCase() === confirmLabel;
  useEffect(() => { const dialog = dialogRef.current; if (dialog === null) return; if (open && !dialog.open) dialog.showModal(); if (!open && dialog.open) dialog.close(); }, [open]);
  function close(): void { setConfirmation(""); onCancel(); window.setTimeout(() => restoreFocus.current?.focus(), 0); }
  function submit(event: SyntheticEvent<HTMLFormElement, SubmitEvent>): void {
    event.preventDefault();
    if (!matches) return;
    setConfirmation("");
    onConfirm();
    dialogRef.current?.close();
    window.setTimeout(() => restoreFocus.current?.focus(), 0);
  }
  return <dialog className="confirm-dialog" onCancel={close} ref={dialogRef}>
    <form method="dialog" onSubmit={submit}>
      <h2>{title}</h2>
      <p>{description}</p>
      <label className="field-block">
        <span>Type <strong>{confirmLabel}</strong> to confirm</span>
        <input autoCapitalize="characters" autoComplete="off" autoCorrect="off" autoFocus className="mono" enterKeyHint="done" onChange={(event) => { setConfirmation(event.currentTarget.value); }} spellCheck={false} value={confirmation} />
      </label>
      <div>
        <button className="secondary-button" onClick={close} type="button">Cancel</button>
        <button className="danger-button" disabled={!matches} type="submit">{confirmLabel}</button>
      </div>
    </form>
  </dialog>;
}

/** Destructive control with typed confirmation, per the interface system's burn action. */
export function BurnAction({ label, title, description, confirmLabel, onConfirm, disabled = false }: { readonly label: string; readonly title: string; readonly description: string; readonly confirmLabel: string; readonly onConfirm: () => void; readonly disabled?: boolean }) {
  const trigger = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  return <>
    <button className="danger-button" disabled={disabled} onClick={() => { setOpen(true); }} ref={trigger} type="button">{label}</button>
    <ConfirmDialog confirmLabel={confirmLabel} description={description} onCancel={() => { setOpen(false); }} onConfirm={() => { setOpen(false); onConfirm(); }} open={open} restoreFocus={trigger} title={title} />
  </>;
}

export function NavigationGuard({ when, requiredWording = "the required parts", title, description }: { readonly when: boolean; readonly requiredWording?: string; readonly title?: string; readonly description?: string }) {
  const blocker = useBlocker(when);
  const dialogRef = useRef<HTMLDialogElement>(null);
  useEffect(() => { function beforeUnload(event: BeforeUnloadEvent): void { if (when) event.preventDefault(); } window.addEventListener("beforeunload", beforeUnload); return () => { window.removeEventListener("beforeunload", beforeUnload); }; }, [when]);
  useEffect(() => { const dialog = dialogRef.current; if (dialog === null) return; if (blocker.state === "blocked" && !dialog.open) dialog.showModal(); if (blocker.state !== "blocked" && dialog.open) dialog.close(); }, [blocker.state]);
  if (blocker.state !== "blocked") return null;
  const reset = blocker.reset;
  function stay(): void { dialogRef.current?.close(); reset(); }
  return <dialog className="confirm-dialog" onCancel={(event) => { event.preventDefault(); stay(); }} ref={dialogRef}>
    <h2>{title ?? `Save ${requiredWording} first?`}</h2>
    <p>{description ?? "Kryptex keeps no copy. Once you leave this page, they cannot be shown again."}</p>
    <div>
      <button autoFocus className="primary-button" onClick={stay} type="button">Stay on this page</button>
      <button className="danger-button" onClick={() => { blocker.proceed(); }} type="button">Leave anyway</button>
    </div>
  </dialog>;
}
