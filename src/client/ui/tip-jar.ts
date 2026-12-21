import { PAYPAL_TIP_HANDLE, PAYPAL_TIP_URL } from "../config";

export type TipAmountOption = 3 | 5 | 10 | "custom";

export const TIP_AMOUNT_OPTIONS: ReadonlyArray<{
  value: TipAmountOption;
  label: string;
}> = [
  { value: 3, label: "$3" },
  { value: 5, label: "$5" },
  { value: 10, label: "$10" },
  { value: "custom", label: "Custom" },
];

export function buildPayPalTipUrl(amount: TipAmountOption): string {
  if (typeof amount === "number" && Number.isFinite(amount) && amount > 0) {
    return `${PAYPAL_TIP_URL}/${amount}USD`;
  }
  return PAYPAL_TIP_URL;
}

export function parseTipAmountOption(raw: string | undefined): TipAmountOption {
  if (raw === "3") return 3;
  if (raw === "5") return 5;
  if (raw === "10") return 10;
  return "custom";
}

export function renderTipJarCard(selectedAmount: TipAmountOption): string {
  const tipUrl = buildPayPalTipUrl(selectedAmount);
  const ctaLabel =
    typeof selectedAmount === "number"
      ? `Tip $${selectedAmount} via PayPal`
      : "Send a Tip via PayPal";

  return `
    <section class="rail-card tip-jar-card" id="tip-jar-section" aria-label="Support via PayPal Tip Jar">
      <div class="rail-head">
        <h3 class="rail-title tip-jar-title">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M17 8h1a4 4 0 1 1 0 8h-1"/>
            <path d="M3 8h14v9a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4Z"/>
            <line x1="6" y1="2" x2="6" y2="4"/>
            <line x1="10" y1="2" x2="10" y2="4"/>
            <line x1="14" y1="2" x2="14" y2="4"/>
          </svg>
          Tip Jar
        </h3>
        <span class="tip-jar-badge">Free &amp; Ad-Free</span>
      </div>

      <p class="tip-jar-copy">
        Saved you VDI troubleshooting time? Buy Tyler a coffee to help cover hosting and Workers AI costs.
      </p>

      <div class="tip-amount-grid" role="group" aria-label="Select tip amount">
        ${TIP_AMOUNT_OPTIONS.map((opt) => {
          const isActive = opt.value === selectedAmount;
          return `<button type="button" class="tip-amount-btn ${isActive ? "active" : ""}" data-tip-amount="${opt.value}" aria-pressed="${isActive ? "true" : "false"}">${opt.label}</button>`;
        }).join("")}
      </div>

      <a
        href="${tipUrl}"
        target="_blank"
        rel="noopener noreferrer"
        class="btn btn-paypal btn-sm"
        id="btn-paypal-tip"
      >
        <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
          <path d="M7.076 21.337H2.47a.641.641 0 0 1-.633-.74L4.944.901C5.026.382 5.474 0 5.998 0h7.46c2.57 0 4.578.543 5.69 1.81 1.01 1.15 1.304 2.42 1.012 4.287-.023.143-.047.288-.077.437-.983 5.05-4.349 6.797-8.647 6.797h-2.19c-.524 0-.968.382-1.05.9l-1.12 7.106zm14.146-14.42a3.35 3.35 0 0 0-.607-.541c-.013.076-.026.175-.041.254-.93 4.778-4.005 7.201-9.138 7.201h-2.19a.563.563 0 0 0-.556.479l-1.187 7.527h-.506l-.24 1.516a.56.56 0 0 0 .554.647h3.882c.46 0 .85-.334.922-.788.06-.26.76-4.852.816-5.09a.932.932 0 0 1 .923-.788h.58c3.76 0 6.705-1.528 7.565-5.946.36-1.847.174-3.388-.777-4.471z"/>
        </svg>
        <span>${ctaLabel}</span>
        <span aria-hidden="true">&rarr;</span>
      </a>

      <div class="tip-jar-handle mono">
        <a href="${PAYPAL_TIP_URL}" target="_blank" rel="noopener noreferrer">${PAYPAL_TIP_HANDLE}</a>
      </div>
    </section>
  `;
}
