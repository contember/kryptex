import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ValueFieldType } from "@kryptex/contracts/payloads";
import { SecretInput, ValueInput } from "./ui";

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

describe("value input", () => {
  function renderType(type: ValueFieldType): string {
    return renderToStaticMarkup(<ValueInput label="Value" onChange={() => undefined} subject="Database password" type={type} value="typed-value" />);
  }

  it("masks only a secret and offers Show only there", () => {
    const secret = renderType("secret");
    expect(attribute(secret, "input", "type")).toBe("password");
    expect(attribute(secret, "button", "aria-label")).toBe("Show Database password");
    const plainTypes: readonly ValueFieldType[] = ["text", "long-secret", "long-text"];
    for (const type of plainTypes) {
      const markup = renderType(type);
      expect(markup).not.toContain("<button");
      expect(markup).not.toContain('type="password"');
    }
  });

  it("keeps spelling help on plain values and off on secret ones", () => {
    expect(attribute(renderType("text"), "input", "type")).toBe("text");
    expect(attribute(renderType("text"), "input", "spellcheck")).toBe("true");
    expect(attribute(renderType("long-text"), "textarea", "spellcheck")).toBe("true");
    expect(attribute(renderType("long-text"), "textarea", "autocorrect")).toBeUndefined();
    const longSecret = renderType("long-secret");
    expect(attribute(longSecret, "textarea", "spellcheck")).toBe("false");
    expect(attribute(longSecret, "textarea", "autocorrect")).toBe("off");
    expect(attribute(longSecret, "textarea", "autocapitalize")).toBe("off");
  });

  it("locks every type of control once the answer is sealed", () => {
    for (const [type, element] of [["secret", "input"], ["text", "input"], ["long-secret", "textarea"], ["long-text", "textarea"]] satisfies readonly (readonly [ValueFieldType, string])[]) {
      const markup = renderToStaticMarkup(<ValueInput disabled label="Value" onChange={() => undefined} subject="Value" type={type} value="" />);
      expect(attribute(markup, element, "disabled")).toBe("");
    }
  });
});
