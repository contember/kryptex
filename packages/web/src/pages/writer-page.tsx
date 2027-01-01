import { useEffect, useRef, useState, type RefObject } from "react";
import type { RequestSchemaPayload } from "@kryptex/contracts/payloads";
import { decodeBase64Url, decryptRequestSchemaEnvelope, deriveRequestWriteKeys, encodeBase64Url, receiptBase64Url, receiptDisplay, sealRequestResponse } from "@kryptex/crypto";
import { useClient } from "../client-context";
import { canResendAnswer, checkedResponseExpiry, classifyReadFailure, classifySubmitFailure, consumeBundle, exactEnvelopeForRetry, factorFromInput } from "../crypto-flow";
import type { FragmentCapture } from "../fragment";
import { FactorInput, FieldHint, FragmentNotice, LinkProblem, OperationNotice, PageIntro, StatusMessage, ValueInput, normalizedFactorInput, type OperationState } from "../ui";
import { requestResponse, validateRequestAnswers } from "../validation";

interface OpenedSchema { readonly clientNotAfter: number; readonly digest: Uint8Array<ArrayBuffer>; readonly schema: RequestSchemaPayload; readonly serverExpiresAt: number; readonly writeToken: string; }

/** What the writer sees once the answer is sealed: the receipt, and a way to send the same bytes again until the service confirms them. */
export function AnswerResult({ onResend, receipt, receiptMatch, ref, state }: { readonly onResend: () => void; readonly receipt: string; readonly receiptMatch: boolean | null; readonly ref?: RefObject<HTMLDivElement | null>; readonly state: OperationState }) {
  return <>
    <div className="writer-result" ref={ref} tabIndex={-1}>
      {receiptMatch === true ? <StatusMessage tone="success">Answer sent. The person who asked can now open it once. Nothing else is needed from you.</StatusMessage> : null}
      <div className="fingerprint">
        <span>Receipt for your answer</span>
        <strong>{receipt}</strong>
        <p>{receiptMatch === true ? "Kryptex returned the same receipt as this page computed." : receiptMatch === false ? "Kryptex returned a different receipt. Treat the answer as not confirmed and keep this code." : "The answer is not confirmed yet. Keep this code."} If it matters, compare all 64 characters with the person who asked, another way than the link (a call, for example). A match proves only that you both have the same encrypted answer. It does not prove who wrote it, what it says, or that the service behaved.</p>
      </div>
      {canResendAnswer(state) ? <button className="secondary-button" onClick={onResend} type="button">Send the same answer again</button> : null}
    </div>
    <OperationNotice action="answer" state={state} />
  </>;
}

export function WriterPage({ capture }: { readonly capture: FragmentCapture }) {
  const client = useClient();
  const [bundle] = useState(() => consumeBundle(capture, 3));
  const [factor, setFactor] = useState("");
  const [opened, setOpened] = useState<OpenedSchema | null>(null);
  const [answers, setAnswers] = useState<Readonly<Record<string, string>>>({});
  const [envelope, setEnvelope] = useState<string | null>(null);
  const [receipt, setReceipt] = useState<string | null>(null);
  const [receiptMatch, setReceiptMatch] = useState<boolean | null>(null);
  const [confirmed, setConfirmed] = useState(false);
  const [state, setState] = useState<OperationState>("idle");
  const result = useRef<HTMLDivElement>(null);
  useEffect(() => { if (receipt !== null) result.current?.focus(); }, [receipt]);

  async function inspect(): Promise<void> {
    if (bundle?.kind !== 3) return;
    setState("working");
    try {
      const factorBytes = await factorFromInput(bundle.factorMode, bundle.salt, normalizedFactorInput(bundle.factorMode, factor));
      const keys = await deriveRequestWriteKeys(bundle.version, bundle.writeSeed, bundle.factorMode, factorBytes);
      const response = await client.requestSchema({ locator: encodeBase64Url(bundle.requestLocator), writeToken: encodeBase64Url(keys.writeToken) });
      const serverExpiresAt = checkedResponseExpiry(bundle.serverExpiresAt, response.metadata.serverExpiresAt);
      const result = await decryptRequestSchemaEnvelope(response.bytes, keys.schemaKey, bundle, serverExpiresAt, Math.floor(Date.now() / 1_000));
      setOpened({ clientNotAfter: result.header.clientNotAfter, digest: result.header.schemaDigest, schema: result.payload, serverExpiresAt, writeToken: encodeBase64Url(keys.writeToken) });
      setState("done");
    } catch (error) { setState(classifyReadFailure(error)); }
  }

  async function submit(): Promise<void> {
    if (bundle?.kind !== 3 || opened === null) return;
    setState("working");
    try {
      const exact = await exactEnvelopeForRetry(envelope, async () => {
        return encodeBase64Url(await sealRequestResponse({ bundle, expectedClientNotAfter: opened.clientNotAfter, payload: requestResponse(opened.schema, answers), schemaDigest: opened.digest }));
      });
      if (envelope === null) setEnvelope(exact);
      const bytes = decodeBase64Url(exact);
      const localBase64 = await receiptBase64Url(bytes);
      setReceipt(await receiptDisplay(bytes));
      const response = await client.submitRequest({ envelope: exact, locator: encodeBase64Url(bundle.requestLocator), writeToken: opened.writeToken });
      setReceiptMatch(response.receipt === localBase64);
      setState(response.receipt === localBase64 ? "done" : "unknown");
    } catch (error) { setState(classifySubmitFailure(error, state)); }
  }

  const answerValidation = opened === null ? { message: "", valid: false } : validateRequestAnswers(opened.schema, answers);
  const sealed = envelope !== null;
  const started = Object.values(answers).some((value) => value.length > 0);

  if (bundle?.kind !== 3) return <LinkProblem capture={capture} flow="link" />;

  return <div className="task-page task-page--narrow">
    <PageIntro title="Someone asked you for information">
      <p>Reading the request sends nothing. Your answer is encrypted on this device, and only the person who asked can open it. Kryptex cannot read it.</p>
    </PageIntro>
    <FragmentNotice capture={capture} />

    {opened === null
      ? <form className="simple-form" onSubmit={(event) => { event.preventDefault(); if (state !== "working") void inspect(); }}>
        {bundle.factorMode !== 0
          ? <FactorInput mode={bundle.factorMode === 1 ? 1 : 2} onChange={setFactor} value={factor} />
          : null}
        <button className="primary-button full-button" disabled={state === "working"} type="submit">{state === "working" ? "Opening…" : "Open the request"}</button>
      </form>
      : <>
        <section className="requester-content">
          <p className="eyebrow">Provided by requester</p>
          <h2>{opened.schema.title}</h2>
          {sealed ? <StatusMessage tone="warning">Your answers are encrypted and locked, so you can no longer edit them. Trying again sends exactly the same answer.</StatusMessage> : null}
          <div className="simple-form">
            {opened.schema.fields.map((field) => field.type === "instruction"
              ? <div className="requester-note" key={field.id}>
                <strong>{field.label}</strong>
                {field.help.length === 0 ? null : <p>{field.help}</p>}
              </div>
              : <div className="field-block" key={field.id}>
                <ValueInput disabled={sealed} label={`${field.label}${field.required ? "" : " (optional)"}`} onChange={(value) => { setAnswers({ ...answers, [field.id]: value }); }} subject={field.label} type={field.type} value={answers[field.id] ?? ""} />
                {field.help.length === 0 ? null : <span className="field-hint field-hint--requester">{field.help}</span>}
              </div>)}
          </div>
        </section>

        {receipt === null
          ? <div className="simple-form">
            {sealed ? null : started && !answerValidation.valid ? <StatusMessage tone="warning">{answerValidation.message}</StatusMessage> : <FieldHint>{started ? answerValidation.message : "Fill in the answers. Nothing is sent while you type."}</FieldHint>}
            <label className="check-label">
              <input checked={confirmed} disabled={sealed} onChange={(event) => { setConfirmed(event.currentTarget.checked); }} type="checkbox" />
              <span>I checked my answers. Only one answer can be accepted, and this link stops working after that.</span>
            </label>
            <button className="primary-button full-button" aria-describedby={answerValidation.valid && !confirmed ? "submit-blocked" : undefined} disabled={!answerValidation.valid || !confirmed || state === "working"} onClick={() => { void submit(); }} type="button">{state === "working" ? "Sending…" : envelope === null ? "Send the answer" : "Send the same answer again"}</button>
            {answerValidation.valid && !confirmed ? <p className="blocked-reason" id="submit-blocked">Tick the box above to confirm your answers.</p> : null}
          </div>
          : <AnswerResult onResend={() => { void submit(); }} receipt={receipt} receiptMatch={receiptMatch} ref={result} state={state} />}
      </>}
    {receipt === null ? <OperationNotice action={opened === null ? "open" : "seal"} state={state} /> : null}
  </div>;
}
