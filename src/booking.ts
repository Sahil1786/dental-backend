import { createHmac, randomInt, timingSafeEqual } from "node:crypto";

type RazorpayOrder = {
  id: string;
  amount: number;
  currency: string;
};

function requiredEnvironmentValue(name: string): string {
  const value = process.env[name]?.trim();
  if (!value) {
    throw new Error(`${name} is not configured.`);
  }
  return value;
}

export function normalizeE164Phone(value: string): string | null {
  const normalized = value.trim().replace(/[\s()-]/g, "");
  return /^\+[1-9]\d{7,14}$/.test(normalized) ? normalized : null;
}

export function createOtpCode(): string {
  return randomInt(100000, 1000000).toString();
}

export function hashOtp(mobile: string, code: string): string {
  const pepper = requiredEnvironmentValue("OTP_PEPPER");
  if (pepper.length < 32) {
    throw new Error("OTP_PEPPER must contain at least 32 characters.");
  }
  return createHmac("sha256", pepper).update(`${mobile}:${code}`).digest("hex");
}

export function verifyOtpHash(mobile: string, code: string, expectedHash: string): boolean {
  const actualHash = hashOtp(mobile, code);
  const actual = Buffer.from(actualHash, "hex");
  const expected = Buffer.from(expectedHash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export async function sendWhatsappOtp(mobile: string, code: string): Promise<void> {
  const accessToken = requiredEnvironmentValue("WHATSAPP_ACCESS_TOKEN");
  const phoneNumberId = requiredEnvironmentValue("WHATSAPP_PHONE_NUMBER_ID");
  const templateName = requiredEnvironmentValue("WHATSAPP_OTP_TEMPLATE_NAME");
  const apiVersion = process.env.WHATSAPP_API_VERSION?.trim() || "v22.0";
  const languageCode = process.env.WHATSAPP_OTP_LANGUAGE?.trim() || "en";
  if (!/^v\d+\.\d+$/.test(apiVersion)) {
    throw new Error("WHATSAPP_API_VERSION must be a version such as v22.0.");
  }

  const response = await fetch(`https://graph.facebook.com/${apiVersion}/${phoneNumberId}/messages`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${accessToken}`,
      "Content-Type": "application/json"
    },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to: mobile.slice(1),
      type: "template",
      template: {
        name: templateName,
        language: { code: languageCode },
        components: [{
          type: "body",
          parameters: [{ type: "text", text: code }]
        }]
      }
    })
  });

  if (!response.ok) {
    throw new Error("WhatsApp could not deliver the verification message.");
  }
}

function zonedParts(date: Date, timeZone: string): Record<string, number> {
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23"
  }).formatToParts(date);

  return Object.fromEntries(
    parts
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, Number(part.value)])
  );
}

export function localDateTimeToUtc(date: string, time: string, timeZone: string): Date {
  const dateMatch = /^(\d{4})-(\d{2})-(\d{2})$/.exec(date);
  const timeMatch = /^([01]\d|2[0-3]):([0-5]\d)$/.exec(time);
  if (!dateMatch || !timeMatch) {
    throw new Error("A valid local date and 24-hour time are required.");
  }

  const [, yearText, monthText, dayText] = dateMatch;
  const [, hourText, minuteText] = timeMatch;
  const desired = {
    year: Number(yearText),
    month: Number(monthText),
    day: Number(dayText),
    hour: Number(hourText),
    minute: Number(minuteText),
    second: 0
  };
  const candidate = new Date(Date.UTC(
    desired.year,
    desired.month - 1,
    desired.day,
    desired.hour,
    desired.minute
  ));
  if (
    candidate.getUTCFullYear() !== desired.year ||
    candidate.getUTCMonth() + 1 !== desired.month ||
    candidate.getUTCDate() !== desired.day
  ) {
    throw new Error("A valid local date is required.");
  }

  for (let attempt = 0; attempt < 3; attempt += 1) {
    const represented = zonedParts(candidate, timeZone);
    const difference =
      Date.UTC(desired.year, desired.month - 1, desired.day, desired.hour, desired.minute) -
      Date.UTC(
        represented.year,
        represented.month - 1,
        represented.day,
        represented.hour,
        represented.minute,
        represented.second
      );
    if (difference === 0) {
      return candidate;
    }
    candidate.setTime(candidate.getTime() + difference);
  }

  const verified = zonedParts(candidate, timeZone);
  if (
    verified.year !== desired.year ||
    verified.month !== desired.month ||
    verified.day !== desired.day ||
    verified.hour !== desired.hour ||
    verified.minute !== desired.minute
  ) {
    throw new Error("That local time does not exist in the clinic timezone.");
  }
  return candidate;
}

export function getLocalDateParts(date: Date, timeZone: string): {
  date: string;
  dayOfWeek: number;
  time: string;
} {
  const parts = zonedParts(date, timeZone);
  const dateText = [
    String(parts.year).padStart(4, "0"),
    String(parts.month).padStart(2, "0"),
    String(parts.day).padStart(2, "0")
  ].join("-");
  const dayOfWeek = new Date(`${dateText}T12:00:00.000Z`).getUTCDay();
  return {
    date: dateText,
    dayOfWeek,
    time: `${String(parts.hour).padStart(2, "0")}:${String(parts.minute).padStart(2, "0")}`
  };
}

export async function createRazorpayOrder(
  amountMinor: number,
  receipt: string
): Promise<RazorpayOrder> {
  const keyId = requiredEnvironmentValue("RAZORPAY_KEY_ID");
  const keySecret = requiredEnvironmentValue("RAZORPAY_KEY_SECRET");
  const authorization = Buffer.from(`${keyId}:${keySecret}`).toString("base64");
  const response = await fetch("https://api.razorpay.com/v1/orders", {
    method: "POST",
    headers: {
      Authorization: `Basic ${authorization}`,
      "Content-Type": "application/json"
    },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({
      amount: amountMinor,
      currency: "INR",
      receipt,
      notes: { internalPaymentId: receipt }
    })
  });

  if (!response.ok) {
    throw new Error("Razorpay could not create the payment order.");
  }
  const result: unknown = await response.json();
  if (
    typeof result !== "object" ||
    result === null ||
    !("id" in result) ||
    typeof result.id !== "string" ||
    !("amount" in result) ||
    typeof result.amount !== "number" ||
    !("currency" in result) ||
    typeof result.currency !== "string"
  ) {
    throw new Error("Razorpay returned an invalid payment order.");
  }
  return { id: result.id, amount: result.amount, currency: result.currency };
}

export function verifyRazorpaySignature(orderId: string, paymentId: string, signature: string): boolean {
  const keySecret = requiredEnvironmentValue("RAZORPAY_KEY_SECRET");
  const expected = createHmac("sha256", keySecret).update(`${orderId}|${paymentId}`).digest();
  const actual = Buffer.from(signature, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

export function verifyRazorpayWebhookSignature(rawBody: Buffer, signature: string): boolean {
  const webhookSecret = requiredEnvironmentValue("RAZORPAY_WEBHOOK_SECRET");
  const expected = createHmac("sha256", webhookSecret).update(rawBody).digest();
  const actual = Buffer.from(signature, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
