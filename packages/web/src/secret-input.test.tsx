import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { SecretInput } from "./ui";

function render(disabled = false): string {
  return renderToStaticMarkup(<SecretInput disabled={disabled} label="API key (optional)" onChange={() => undefined} subject="API key" value="typed-value" />);
}

function attribute(markup: string, element: string, name: string): string | undefined {
  const tag = new RegExp(`<${element}\\b[^>]*>`, "u").exec(markup)?.[0] ?? "";
  return new RegExp(`\\s${name}="([^"]*)"`, "iu").exec(tag)?.[1];
}

describe("secret input", () => {
  it("starts masked with a Show toggle bound to the input", () => {
    const markup = render();
    expect(attribute(markup, "input", "type")).toBe("password");
    expect(attribute(markup, "button", "type")).toBe("button");
    expect(attribute(markup, "button", "aria-label")).toBe("Show API key");
    expect(attribute(markup, "button", "aria-controls")).toBe(attribute(markup, "input", "id"));
    expect(markup).toContain(">Show</button>");
  });

  it("refuses autocomplete, autocorrect and spellcheck, so showing the value cannot send or rewrite it", () => {
    const markup = render();
    expect(attribute(markup, "input", "autocomplete")).toBe("off");
    expect(attribute(markup, "input", "autocorrect")).toBe("off");
    expect(attribute(markup, "input", "autocapitalize")).toBe("off");
    expect(attribute(markup, "input", "spellcheck")).toBe("false");
  });

  it("keeps the toggle out of the label, so it is not part of the input's name", () => {
    const label = /<label>.*<\/label>/u.exec(render())?.[0] ?? "";
    expect(label).toContain("API key (optional)");
    expect(label).not.toContain("Show");
  });

  it("leaves the toggle usable on a locked answer", () => {
    const markup = render(true);
    expect(attribute(markup, "input", "disabled")).toBe("");
    expect(attribute(markup, "button", "disabled")).toBeUndefined();
  });
});
