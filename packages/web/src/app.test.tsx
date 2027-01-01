import { renderToStaticMarkup } from "react-dom/server";
import type { ReactNode } from "react";
import { RouterProvider, createMemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";
import { APP_ROUTES } from "./app";
import { RequestPage, requestShareArtifacts } from "./pages/request-page";
import { SendPage, sendShareArtifacts } from "./pages/send-page";
import { PairPage } from "./pages/static-pages";
import { AnswerResult } from "./pages/writer-page";
import { LinkProblem, OperationNotice, ProtectionOptions, SecretField, ShareSlip, type OperationState } from "./ui";
import { creationPath, gatePath, parseCreationIntent } from "./verification";

function render(element: ReactNode): string {
  return renderToStaticMarkup(<RouterProvider router={createMemoryRouter([{ path: "/", element }], { initialEntries: ["/"] })} />);
}

describe("real route surface", () => {
  it("declares every product route", () => { expect(APP_ROUTES).toEqual(["/", "/send", "/request", "/s", "/m", "/r", "/i", "/gate", "/pair", "/pair/device", "/pair/device/confirm", "/d", "/security"]); });
  it("composes before verification and keeps advanced options disclosed", () => { const send = render(<SendPage />); const request = render(<RequestPage />); expect(send).toContain("<textarea"); expect(send).toContain("Encrypt and create link"); expect(send).toContain("<summary>Protection and opens</summary>"); expect(send.indexOf("<details")).toBeLessThan(send.indexOf("Extra protection")); expect(request).toContain("Request title"); expect(request).toContain("Instructions"); expect(request).toContain("<summary>Field options</summary>"); expect(request).toContain("<summary>Protection</summary>"); expect(request).toContain("Note only (no answer)"); expect(request).toContain("secondary-button"); expect(send).not.toContain("preview"); });
  it("states the expiry contract before the create action, outside any disclosure", () => { const send = render(<SendPage />); expect(send.indexOf("Access ends after")).toBeLessThan(send.indexOf("<details")); expect(send).toContain("Access ends after 7 days"); expect(send).toContain("deletion is retried"); expect(send).toContain("can be opened once"); expect(render(<RequestPage />)).toContain("Access ends after 7 days"); });
  it("routes creation through an isolated gate document", () => { expect(gatePath("send")).toBe("/gate?intent=send"); expect(gatePath("request")).toBe("/gate?intent=request"); expect(parseCreationIntent("?intent=send")).toBe("send"); expect(parseCreationIntent("?intent=request&extra=x")).toBeNull(); expect(creationPath("request")).toBe("/request"); });
  it("renders the recipient, separate factor, then optional management artifact", () => { const markup = render(<ShareSlip artifacts={[{ channel: "Recipient channel", id: "recipient", required: true, title: "Recipient link", value: "RECIPIENT-URL" }, { channel: "Separate channel", id: "factor", required: true, title: "Second key", value: "KEY-ONLY" }, { channel: "Local custody", id: "management", required: false, title: "Management link", value: "MANAGEMENT-URL" }]} onSaved={() => undefined} saved={{}} title="Secret" />); expect(markup.indexOf("RECIPIENT-URL")).toBeLessThan(markup.indexOf("KEY-ONLY")); expect(markup.indexOf("KEY-ONLY")).toBeLessThan(markup.indexOf("MANAGEMENT-URL")); expect(markup).toContain("Saved or not needed"); expect(markup).toContain("Copy"); expect(markup).toContain("0 of 3 parts saved"); expect(markup).toContain("Required"); expect(markup).not.toContain("not generated"); });
  it("lists every value type plus the request-only instruction", () => { const request = render(<RequestPage />); for (const label of ["Secret", "Plain text", "Long secret (several lines)", "Long text (several lines)", "Note only (no answer)"]) expect(request).toContain(label); expect(render(<SendPage />)).not.toContain("Note only (no answer)"); });
  it("prefills a pairing code from the fragment and wipes the copied bytes", () => { const fragmentBytes = new TextEncoder().encode("abcd-efgh"); const markup = render(<PairPage capture={{ canonicalPathname: "/pair", fragmentBytes, hadFragment: true }} />); expect(markup).toContain('value="ABCD-EFGH"'); expect(markup).toContain("Approve only a code that your own terminal shows"); expect(Array.from(fragmentBytes).every((byte) => byte === 0)).toBe(true); });
  it("keeps concealed values out of initial markup", () => { expect(renderToStaticMarkup(<SecretField label="API key" value="must-not-render" />)).not.toContain("must-not-render"); });
  it("uses generic failure copy", () => { expect(renderToStaticMarkup(<OperationNotice state="unknown" />)).toContain("could not confirm"); expect(renderToStaticMarkup(<OperationNotice state="unavailable" />)).not.toContain("Error:"); });
  it("offers a refused answer again and does not blame the link", () => {
    const result = (state: OperationState): string => renderToStaticMarkup(<AnswerResult onResend={() => undefined} receipt="0A1B2C3D" receiptMatch={state === "done" ? true : null} state={state} />);
    expect(result("unavailable")).toContain("Send the same answer again</button>");
    expect(result("unavailable")).toContain("Kryptex did not accept the answer.");
    expect(result("unavailable")).not.toContain("This link does not work");
    expect(result("unknown")).toContain("Send the same answer again</button>");
    expect(result("working")).not.toContain("</button>");
    expect(result("done")).not.toContain("</button>");
  });
  it("defaults a write link to link-only protection and a sent secret to a second key", () => { const request = render(<RequestPage />); const send = render(<SendPage />); expect(request).toContain("Anyone who has the write link can answer"); expect(request).not.toContain("The other person also needs the second key"); expect(send).toContain("The recipient also needs the second key"); });
  it("offers an open action only on artifacts that carry one", () => { const markup = render(<ShareSlip artifacts={[{ channel: "Send it", id: "write", required: true, title: "Write link", value: "WRITE-URL" }, { channel: "Keep it", id: "pickup", openLabel: "Open", required: true, title: "Pickup link", value: "PICKUP-URL" }]} onSaved={() => undefined} saved={{}} title="Request sealed" />); expect(markup).toContain('href="PICKUP-URL"'); expect(markup).toContain('target="_blank"'); expect(markup).toContain('rel="noopener noreferrer"'); expect(markup).toContain(">Open</a>"); expect(markup).not.toContain('href="WRITE-URL"'); });
  it("states the limits of every protection mode", () => { const markup = renderToStaticMarkup(<ProtectionOptions onChange={() => undefined} value="second-key" />); expect(markup).toContain("same device or account may not be independent"); expect(markup).toContain("a weak passphrase can still be guessed"); expect(markup).toContain("bearer credential"); });
  it("offers copy while a value stays concealed", () => { const markup = renderToStaticMarkup(<SecretField label="API key" value="must-not-render" />); expect(markup).toContain(">Copy</button>"); expect(markup).toContain(">Show</button>"); expect(markup).not.toContain("must-not-render"); });
  it("offers maximum opens as a fixed choice from 1 to 10", () => { const send = render(<SendPage />); expect(send).not.toContain('type="number"'); expect(send).toContain('<option value="10">10</option>'); });
  it("says why the create button is disabled", () => { expect(render(<SendPage />)).toContain("Write or paste the secret."); expect(render(<RequestPage />)).toContain("Give the request a title."); });
  it("marks only the links for the other person as shareable", () => {
    const send = sendShareArtifacts({ management: "MANAGEMENT-URL", recipient: "RECIPIENT-URL", secondKey: "KEY-ONLY" });
    const request = requestShareArtifacts({ pickup: "PICKUP-URL", secondKey: "KEY-ONLY", write: "WRITE-URL" });
    expect(send.map((artifact) => artifact.id)).toEqual(["recipient", "factor", "management"]);
    expect(request.map((artifact) => artifact.id)).toEqual(["write", "factor", "pickup"]);
    expect(send.filter((artifact) => artifact.shareable === true).map((artifact) => artifact.id)).toEqual(["recipient"]);
    expect(request.filter((artifact) => artifact.shareable === true).map((artifact) => artifact.id)).toEqual(["write"]);
  });
  describe("with a share sheet", () => {
    afterEach(() => { vi.unstubAllGlobals(); });
    function shareRows(artifacts: Parameters<typeof ShareSlip>[0]["artifacts"]): string[] {
      vi.stubGlobal("navigator", { share: () => Promise.resolve() });
      const markup = render(<ShareSlip artifacts={artifacts} onSaved={() => undefined} saved={{}} title="Secret" />);
      return markup.split('<li class="share-row').slice(1);
    }
    it("renders Share on the recipient link and nowhere else in the real send list", () => {
      const rows = shareRows(sendShareArtifacts({ management: "MANAGEMENT-URL", recipient: "RECIPIENT-URL", secondKey: "KEY-ONLY" }));
      expect(rows).toHaveLength(3);
      expect(rows[0]).toContain("RECIPIENT-URL"); expect(rows[0]).toContain(">Share</button>");
      expect(rows[1]).toContain("KEY-ONLY"); expect(rows[1]).not.toContain(">Share</button>");
      expect(rows[2]).toContain("MANAGEMENT-URL"); expect(rows[2]).not.toContain(">Share</button>");
    });
    it("renders Share on the write link and nowhere else in the real request list", () => {
      const rows = shareRows(requestShareArtifacts({ pickup: "PICKUP-URL", secondKey: "KEY-ONLY", write: "WRITE-URL" }));
      expect(rows).toHaveLength(3);
      expect(rows[0]).toContain("WRITE-URL"); expect(rows[0]).toContain(">Share</button>");
      expect(rows[1]).toContain("KEY-ONLY"); expect(rows[1]).not.toContain(">Share</button>");
      expect(rows[2]).toContain("PICKUP-URL"); expect(rows[2]).not.toContain(">Share</button>");
    });
  });
  it("renders no Share without a share sheet", () => { const markup = render(<ShareSlip artifacts={sendShareArtifacts({ management: "MANAGEMENT-URL", recipient: "RECIPIENT-URL", secondKey: null })} onSaved={() => undefined} saved={{}} title="Secret" />); expect(markup).toContain("RECIPIENT-URL"); expect(markup).not.toContain(">Share</button>"); });
  it("replaces a link page whose private part is missing", () => { const markup = render(<LinkProblem capture={{ canonicalPathname: "/s", fragmentBytes: null, hadFragment: false }} flow="link" />); expect(markup).toContain("This link is incomplete"); expect(markup).toContain('href="/"'); expect(markup).not.toContain("Someone sent you a secret"); });
});
