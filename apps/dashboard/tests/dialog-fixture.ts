import { test as base } from "@playwright/test";

export * from "@playwright/test";

export const test = base.extend({
  context: async ({ context }, use) => {
    await context.addInitScript(() => {
      document.addEventListener("DOMContentLoaded", () => {
        const style = document.createElement("style");
        const surfaces = [
          "dialog",
          "[role=dialog]",
          "[role=alertdialog]",
          "[data-slot=dialog-content]",
          "[data-slot=dialog-overlay]",
          "[data-slot=alert-dialog-overlay]",
          "[data-slot=select-content]",
          "[data-slot=popover-content]",
        ];
        style.textContent = `${surfaces.join(",")}{animation:none!important;transition:none!important;scroll-behavior:auto!important}`;
        document.head.appendChild(style);
      }, { once: true });
    });
    await use(context);
  },
});
