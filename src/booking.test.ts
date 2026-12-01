import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import test from "node:test";
import {
  createOtpCode,
  getLocalDateParts,
  hashOtp,
  localDateTimeToUtc,
  normalizeE164Phone,
  verifyOtpHash,
  verifyRazorpaySignature,
  verifyRazorpayWebhookSignature
} from "./booking.js";

test("phone normalization accepts international numbers and rejects ambiguous local numbers", () => {
  assert.equal(normalizeE164Phone(" +91 98765-43210 "), "+919876543210");
  assert.equal(normalizeE164Phone("9876543210"), null);
});

test("OTP hashes are keyed and codes have six digits", () => {
  const previousPepper = process.env.OTP_PEPPER;
  process.env.OTP_PEPPER = "test-only-random-pepper-value-32-chars";
  try {
    const code = createOtpCode();
    const digest = hashOtp("+919876543210", code);
    assert.match(code, /^\d{6}$/);
    assert.equal(verifyOtpHash("+919876543210", code, digest), true);
    assert.equal(verifyOtpHash("+919876543210", "000000", digest), false);
  } finally {
    if (previousPepper === undefined) {
      delete process.env.OTP_PEPPER;
    } else {
      process.env.OTP_PEPPER = previousPepper;
    }
  }
});

test("clinic-local date and time convert to UTC consistently", () => {
  const date = localDateTimeToUtc("2026-12-01", "09:00", "Asia/Kolkata");
  assert.equal(date.toISOString(), "2026-12-01T03:30:00.000Z");
  assert.deepEqual(getLocalDateParts(date, "Asia/Kolkata"), {
    date: "2026-12-01",
    dayOfWeek: 2,
    time: "09:00"
  });
  assert.throws(() => localDateTimeToUtc("2026-02-30", "09:00", "Asia/Kolkata"));
});

test("Razorpay checkout and webhook signatures are verified", () => {
  const previousSecret = process.env.RAZORPAY_KEY_SECRET;
  const previousWebhookSecret = process.env.RAZORPAY_WEBHOOK_SECRET;
  process.env.RAZORPAY_KEY_SECRET = "checkout-test-secret";
  process.env.RAZORPAY_WEBHOOK_SECRET = "webhook-test-secret";
  try {
    const checkoutSignature = createHmac("sha256", process.env.RAZORPAY_KEY_SECRET)
      .update("order_test|payment_test")
      .digest("hex");
    const rawBody = Buffer.from('{"event":"payment.captured"}');
    const webhookSignature = createHmac("sha256", process.env.RAZORPAY_WEBHOOK_SECRET)
      .update(rawBody)
      .digest("hex");
    assert.equal(verifyRazorpaySignature("order_test", "payment_test", checkoutSignature), true);
    assert.equal(verifyRazorpaySignature("order_test", "payment_other", checkoutSignature), false);
    assert.equal(verifyRazorpayWebhookSignature(rawBody, webhookSignature), true);
    assert.equal(verifyRazorpayWebhookSignature(Buffer.from("{}"), webhookSignature), false);
  } finally {
    if (previousSecret === undefined) {
      delete process.env.RAZORPAY_KEY_SECRET;
    } else {
      process.env.RAZORPAY_KEY_SECRET = previousSecret;
    }
    if (previousWebhookSecret === undefined) {
      delete process.env.RAZORPAY_WEBHOOK_SECRET;
    } else {
      process.env.RAZORPAY_WEBHOOK_SECRET = previousWebhookSecret;
    }
  }
});
