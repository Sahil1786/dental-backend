import "dotenv/config";
import cors from "cors";
import express, { type NextFunction, type Request, type Response } from "express";
import helmet from "helmet";
import { randomBytes } from "node:crypto";
import { z } from "zod";
import { createOpaqueToken, hashPassword, hashToken, verifyPassword } from "./auth.js";
import {
  createOtpCode,
  createRazorpayOrder,
  getLocalDateParts,
  hashOtp,
  localDateTimeToUtc,
  normalizeE164Phone,
  sendWhatsappOtp,
  verifyOtpHash,
  verifyRazorpaySignature,
  verifyRazorpayWebhookSignature
} from "./booking.js";
import { isFdiToothNumber } from "./dental.js";
import { PrismaClient } from "@prisma/dental-client-clinic";

declare global {
  namespace Express {
    interface Request {
      rawBody?: Buffer;
    }
  }
}

const app = express();
const prisma = new PrismaClient();
const port = Number(process.env.PORT ?? 4000);
const frontendOrigin = process.env.FRONTEND_ORIGIN ?? "https://dentalum.sahilkaitha2.workers.dev";
const sessionCookieName = "dental_session";
const patientSessionCookieName = "dental_patient_session";
const sessionLifetimeDays = 7;
const inviteLifetimeHours = 48;
const patientOtpLifetimeMinutes = 5;
const patientSessionLifetimeDays = 1;

const loginSchema = z.object({
  email: z.string().trim().email().max(191).transform((email) => email.toLowerCase()),
  password: z.string().min(1).max(256),
  clinicSlug: z.string().trim().min(1).max(100).optional()
});

const adminProfileSchema = z.object({
  fullName: z.string().trim().min(2).max(191),
  email: z.string().trim().email().max(191).transform((email) => email.toLowerCase()),
  phone: z.string().trim().max(24).transform((phone) => phone || null),
  currentPassword: z.string().min(1).max(256).optional(),
  newPassword: z.string().min(12).max(256).optional()
}).strict().superRefine((profile, context) => {
  if (Boolean(profile.currentPassword) !== Boolean(profile.newPassword)) {
    context.addIssue({
      code: "custom",
      message: "Enter both your current password and a new password of at least 12 characters.",
      path: ["newPassword"]
    });
  }
});

const activateSchema = z.object({
  token: z.string().min(32).max(128),
  password: z.string().min(12).max(256)
});

const staffInviteSchema = z.object({
  fullName: z.string().trim().min(2).max(191),
  email: z.string().trim().email().max(191).transform((email) => email.toLowerCase()),
  role: z.enum(["DOCTOR", "RECEPTIONIST"]),
  specialization: z.string().trim().max(191).optional(),
  registrationNumber: z.string().trim().max(100).optional(),
  consultationDuration: z.number().int().min(5).max(240).optional()
});

const patientSchema = z.object({
  fullName: z.string().trim().min(2).max(191),
  mobile: z.string().trim().min(8).max(24)
    .transform((value) => normalizeE164Phone(value) ?? "")
    .refine((value) => value.length > 0),
  whatsapp: z.string().trim().min(8).max(24)
    .transform((value) => normalizeE164Phone(value) ?? "")
    .refine((value) => value.length > 0)
    .optional(),
  email: z.string().trim().email().max(191).transform((email) => email.toLowerCase()).optional(),
  dateOfBirth: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).refine(isValidDateOnly).optional(),
  gender: z.enum(["FEMALE", "MALE", "OTHER", "PREFER_NOT_TO_SAY"]).optional(),
  doctorId: z.string().uuid().optional()
});

const toothConditionSchema = z.object({
  toothNumber: z.number().int().refine(isFdiToothNumber),
  condition: z.enum([
    "CARIES",
    "FRACTURE",
    "MISSING",
    "RESTORED",
    "ROOT_CANAL_TREATED",
    "CROWNED",
    "IMPLANT",
    "EXTRACTION_PLANNED",
    "HEALTHY"
  ]),
  surface: z.enum(["MESIAL", "DISTAL", "OCCLUSAL", "INCISAL", "BUCCAL", "LINGUAL", "PALATAL"]).optional(),
  notes: z.string().trim().max(2000).optional()
});

const otpRequestSchema = z.object({
  mobile: z.string().min(8).max(24),
  whatsappConsent: z.literal(true)
});

const otpVerifySchema = z.object({
  mobile: z.string().min(8).max(24),
  code: z.string().regex(/^\d{6}$/),
  patientNumber: z.string().trim().min(1).max(32).transform((value) => value.toUpperCase()).optional()
});

const publicBookingSchema = z.object({
  fullName: z.string().trim().min(2).max(191),
  mobile: z.string().trim().min(8).max(24)
    .transform((value) => normalizeE164Phone(value) ?? "")
    .refine((value) => value.length > 0),
  doctorId: z.string().uuid(),
  startsAt: z.string().datetime(),
  reason: z.string().trim().max(500).optional()
});

const clinicSettingsSchema = z.object({
  name: z.string().trim().min(2).max(191),
  brandName: z.string().trim().max(191),
  logoUrl: z.string().trim().max(2048).refine((value) => !value || isHttpsUrl(value)),
  phone: z.string().trim().max(24),
  email: z.union([z.literal(""), z.string().trim().email().max(191)]),
  address: z.string().trim().max(500),
  timezone: z.string().trim().min(1).max(100)
});

const doctorProfileSchema = z.object({
  fullName: z.string().trim().min(2).max(191),
  phone: z.string().trim().max(24)
    .refine((value) => value.length === 0 || normalizeE164Phone(value) !== null)
    .transform((value) => value ? normalizeE164Phone(value) ?? "" : ""),
  specialization: z.string().trim().max(191),
  registrationNumber: z.string().trim().max(100),
  consultationDuration: z.number().int().min(5).max(240),
  prescriptionAccentColor: z.string().regex(/^#[0-9a-f]{6}$/i),
  prescriptionFooter: z.string().trim().max(500)
});

const prescriptionSchema = z.object({
  notes: z.string().trim().max(4000).optional(),
  items: z.array(z.object({
    medicationId: z.string().uuid().optional(),
    medicationName: z.string().trim().min(2).max(191),
    dosage: z.string().trim().max(100).optional(),
    frequency: z.string().trim().max(100).optional(),
    duration: z.string().trim().max(100).optional(),
    instructions: z.string().trim().max(500).optional()
  })).min(1).max(20)
});

const medicationSchema = z.object({
  name: z.string().trim().min(2).max(191),
  strength: z.string().trim().max(100).transform((value) => value || null),
  form: z.string().trim().max(100).transform((value) => value || null)
}).strict();

const cashPaymentSchema = z.object({
  amountMinor: z.number().int().min(1).max(100_000_000)
}).strict();

const invoiceCreateSchema = z.object({
  dueAt: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).optional(),
  items: z.array(z.object({
    description: z.string().trim().min(2).max(191),
    quantity: z.number().int().min(1).max(1000),
    unitPriceMinor: z.number().int().min(1).max(100_000_000)
  }).strict()).min(1).max(50)
}).strict().superRefine((invoice, context) => {
  const totalMinor = invoice.items.reduce((total, item) => total + item.quantity * item.unitPriceMinor, 0);
  if (!Number.isSafeInteger(totalMinor) || totalMinor > 100_000_000) {
    context.addIssue({ code: "custom", message: "Invoice total must not exceed ₹1,000,000.", path: ["items"] });
  }
});

const availabilitySchema = z.object({
  availability: z.array(z.object({
    dayOfWeek: z.number().int().min(0).max(6),
    startTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/),
    endTime: z.string().regex(/^([01]\d|2[0-3]):[0-5]\d$/)
  })).max(28)
});

const razorpayVerificationSchema = z.object({
  orderId: z.string().min(1).max(100),
  paymentId: z.string().min(1).max(100),
  signature: z.string().regex(/^[a-f\d]{64}$/i)
});

const appointmentStatusSchema = z.object({
  status: z.enum(["CONFIRMED", "CANCELLED"])
});

app.disable("x-powered-by");
app.use(helmet());
app.use(cors({ origin: frontendOrigin, credentials: true }));
app.use(express.json({
  limit: "1mb",
  verify: (request, _response, buffer) => {
    (request as Request).rawBody = Buffer.from(buffer);
  }
}));

app.get("/api/v1/health", async (_request, response) => {
  try {
    await prisma.$runCommandRaw({ ping: 1 });
    response.json({ status: "ok", database: "connected" });
  } catch (error) {
    console.error("Database health check failed:", error instanceof Error ? error.name : "Unknown error");
    response.status(503).json({ status: "error", database: "disconnected" });
  }
});

app.post("/api/v1/auth/login", async (request, response) => {
  const parsed = loginSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a valid email address and password." });
    return;
  }

  const users = await prisma.user.findMany({
    where: {
      email: parsed.data.email,
      status: "ACTIVE",
      ...notDeletedFilter(),
      ...(parsed.data.clinicSlug ? { clinic: { is: { slug: parsed.data.clinicSlug } } } : {})
    },
    include: {
      clinic: true,
      doctor: true,
      userRoles: { include: { role: true } }
    },
    take: 2
  });

  if (users.length > 1) {
    response.status(400).json({ error: "A clinic slug is required to identify this account." });
    return;
  }

  const user = users[0];
  if (!user?.passwordHash || !(await verifyPassword(parsed.data.password, user.passwordHash))) {
    response.status(401).json({ error: "Email or password is incorrect." });
    return;
  }

  const token = createOpaqueToken();
  const expiresAt = new Date(Date.now() + sessionLifetimeDays * 24 * 60 * 60 * 1000);
  await prisma.$transaction([
    prisma.authSession.create({
      data: { userId: user.id, tokenHash: hashToken(token), expiresAt }
    }),
    prisma.user.update({
      where: { id: user.id },
      data: { lastLoginAt: new Date() }
    })
  ]);

  setSessionCookie(response, token);
  response.setHeader("Cache-Control", "no-store");
  response.json({ user: serializeUser(user) });
});

app.post("/api/v1/auth/activate", async (request, response) => {
  const parsed = activateSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Use a valid invitation token and a password of at least 12 characters." });
    return;
  }

  const invite = await prisma.accountInvite.findUnique({
    where: { tokenHash: hashToken(parsed.data.token) },
    include: { user: true }
  });
  const now = new Date();
  if (
    !invite ||
    invite.acceptedAt ||
    invite.expiresAt <= now ||
    invite.user.status !== "INVITED" ||
    invite.user.deletedAt
  ) {
    response.status(400).json({ error: "This invitation is invalid, expired, or already used." });
    return;
  }

  const passwordHash = await hashPassword(parsed.data.password);
  await prisma.$transaction([
    prisma.accountInvite.update({
      where: { id: invite.id },
      data: { acceptedAt: now }
    }),
    prisma.user.update({
      where: { id: invite.userId },
      data: { passwordHash, status: "ACTIVE" }
    })
  ]);

  response.setHeader("Cache-Control", "no-store");
  response.json({ status: "activated" });
});

app.get("/api/v1/auth/me", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }

  response.setHeader("Cache-Control", "no-store");
  response.json({ user: serializeUser(session.user) });
});

app.post("/api/v1/auth/logout", async (request, response) => {
  const token = readSessionToken(request);
  if (token) {
    await prisma.authSession.updateMany({
      where: { tokenHash: hashToken(token), revokedAt: null },
      data: { revokedAt: new Date() }
    });
  }

  clearSessionCookie(response);
  response.status(204).end();
});

app.patch("/api/v1/admin/profile", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const isClinicAdmin = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  if (!isClinicAdmin || !session.user.clinicId) {
    response.status(403).json({ error: "Clinic administrator access is required." });
    return;
  }

  const parsed = adminProfileSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: parsed.error.issues[0]?.message ?? "Enter valid account details." });
    return;
  }
  const currentPassword = parsed.data.currentPassword;
  if (
    parsed.data.newPassword &&
    (!currentPassword || !session.user.passwordHash || !(await verifyPassword(currentPassword, session.user.passwordHash)))
  ) {
    response.status(400).json({ error: "Current password is incorrect." });
    return;
  }

  const passwordHash = parsed.data.newPassword
    ? await hashPassword(parsed.data.newPassword)
    : undefined;
  try {
    const account = await prisma.$transaction(async (transaction) => {
      const updatedAccount = await transaction.user.update({
        where: { id: session.userId },
        data: {
          fullName: parsed.data.fullName,
          email: parsed.data.email,
          phone: parsed.data.phone,
          ...(passwordHash ? { passwordHash } : {})
        },
        select: { fullName: true, email: true, phone: true }
      });
      if (passwordHash) {
        await transaction.authSession.updateMany({
          where: {
            userId: session.userId,
            id: { not: session.id },
            revokedAt: null
          },
          data: { revokedAt: new Date() }
        });
      }
      return updatedAccount;
    });

    response.setHeader("Cache-Control", "no-store");
    response.json({ profile: account });
  } catch (error) {
    if (isUniqueConstraintError(error)) {
      response.status(409).json({ error: "That email is already used by another account in this clinic." });
      return;
    }
    throw error;
  }
});

app.get("/api/v1/public/doctors", async (_request, response) => {
  const clinic = await getPublicClinic();
  if (!clinic) {
    response.status(503).json({ error: "Public appointment booking is not configured for a clinic." });
    return;
  }

  const doctors = await prisma.doctor.findMany({
    where: {
      clinicId: clinic.id,
      ...notDeletedFilter(),
      isAvailable: true,
      user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
    },
    select: {
      id: true,
      specialization: true,
      registrationNumber: true,
      consultationDuration: true,
      user: { select: { fullName: true, phone: true } },
      availabilities: {
        where: { isActive: true },
        select: { dayOfWeek: true, startTime: true, endTime: true }
      }
    },
    orderBy: { createdAt: "asc" }
  });

  response.setHeader("Cache-Control", "no-store");
  response.json({
    clinicName: clinic.name,
    brandName: clinic.brandName || clinic.name,
    logoUrl: clinic.logoUrl,
    phone: clinic.phone,
    address: clinic.address,
    timezone: clinic.timezone,
    doctors
  });
});

app.get("/api/v1/public/appointment-slots", async (request, response) => {
  const clinic = await getPublicClinic();
  const doctorId = typeof request.query.doctorId === "string" ? request.query.doctorId : "";
  const date = typeof request.query.date === "string" ? request.query.date : "";
  if (!clinic || !z.string().uuid().safeParse(doctorId).success || !isValidDateOnly(date)) {
    response.status(400).json({ error: "Choose an active clinic doctor and a valid date." });
    return;
  }
  const today = getLocalDateParts(new Date(), clinic.timezone).date;
  const lastBookableDay = addDateDays(today, 90);
  if (date < today || date > lastBookableDay) {
    response.status(400).json({ error: "Choose an appointment date in the next 90 days." });
    return;
  }

  const doctor = await prisma.doctor.findFirst({
    where: {
      id: doctorId,
      clinicId: clinic.id,
      ...notDeletedFilter(),
      isAvailable: true,
      user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
    },
    include: { availabilities: { where: { isActive: true } } }
  });
  if (!doctor) {
    response.status(404).json({ error: "The selected doctor is not available for public booking." });
    return;
  }

  const requestedDay = new Date(`${date}T12:00:00.000Z`).getUTCDay();
  const dayStart = localDateTimeToUtc(date, "00:00", clinic.timezone);
  const nextDate = new Date(`${date}T12:00:00.000Z`);
  nextDate.setUTCDate(nextDate.getUTCDate() + 1);
  const dayEnd = localDateTimeToUtc(nextDate.toISOString().slice(0, 10), "00:00", clinic.timezone);
  const [appointments, leaves] = await Promise.all([
    prisma.appointment.findMany({
      where: {
        clinicId: clinic.id,
        doctorId,
        status: { not: "CANCELLED" },
        startsAt: { lt: dayEnd },
        endsAt: { gt: dayStart }
      },
      select: { startsAt: true, endsAt: true }
    }),
    prisma.doctorLeave.findMany({
      where: {
        clinicId: clinic.id,
        doctorId,
        startsAt: { lt: dayEnd },
        endsAt: { gt: dayStart }
      },
      select: { startsAt: true, endsAt: true }
    })
  ]);
  const now = new Date();
  const slots: { startsAt: string; endsAt: string; localTime: string }[] = [];

  for (const availability of doctor.availabilities.filter((item) => item.dayOfWeek === requestedDay)) {
    const [startHour, startMinute] = availability.startTime.split(":").map(Number);
    const [endHour, endMinute] = availability.endTime.split(":").map(Number);
    const startMinutes = startHour * 60 + startMinute;
    const endMinutes = endHour * 60 + endMinute;

    for (let minute = startMinutes; minute + doctor.consultationDuration <= endMinutes; minute += doctor.consultationDuration) {
      const localTime = `${String(Math.floor(minute / 60)).padStart(2, "0")}:${String(minute % 60).padStart(2, "0")}`;
      const startsAt = localDateTimeToUtc(date, localTime, clinic.timezone);
      const endsAt = new Date(startsAt.getTime() + doctor.consultationDuration * 60_000);
      const overlapsAppointment = appointments.some((appointment) =>
        appointment.startsAt < endsAt && appointment.endsAt > startsAt
      );
      const overlapsLeave = leaves.some((leave) => leave.startsAt < endsAt && leave.endsAt > startsAt);
      if (startsAt > now && !overlapsAppointment && !overlapsLeave) {
        slots.push({ startsAt: startsAt.toISOString(), endsAt: endsAt.toISOString(), localTime });
      }
    }
  }

  response.setHeader("Cache-Control", "no-store");
  response.json({ timezone: clinic.timezone, slots });
});

app.post("/api/v1/patient/auth/request-code", async (request, response) => {
  const parsed = otpRequestSchema.safeParse(request.body);
  const mobile = parsed.success ? normalizeE164Phone(parsed.data.mobile) : null;
  const clinic = await getPublicClinic();
  if (!parsed.success || !mobile || !clinic) {
    response.status(400).json({ error: "Enter a valid international phone number and accept WhatsApp verification." });
    return;
  }

  const recentRequests = await prisma.patientOtpChallenge.count({
    where: {
      clinicId: clinic.id,
      mobile,
      createdAt: { gt: new Date(Date.now() - 15 * 60_000) }
    }
  });
  if (recentRequests >= 3) {
    response.status(429).json({ error: "Too many verification requests. Please try again later." });
    return;
  }

  const code = createOtpCode();
  let codeHash: string;
  try {
    codeHash = hashOtp(mobile, code);
  } catch (error) {
    console.error("Patient verification is not configured:", error instanceof Error ? error.message : "Unknown error");
    response.status(503).json({ error: "Patient verification is not configured. Please contact the clinic." });
    return;
  }

  const challenge = await prisma.patientOtpChallenge.create({
    data: {
      clinicId: clinic.id,
      mobile,
      codeHash,
      expiresAt: new Date(Date.now() + patientOtpLifetimeMinutes * 60_000),
      consentAt: new Date()
    }
  });

  try {
    await sendWhatsappOtp(mobile, code);
  } catch (error) {
    await prisma.patientOtpChallenge.delete({ where: { id: challenge.id } });
    console.error("WhatsApp verification delivery failed:", error instanceof Error ? error.message : "Unknown error");
    response.status(503).json({ error: "WhatsApp verification is unavailable. Please contact the clinic." });
    return;
  }

  response.setHeader("Cache-Control", "no-store");
  response.status(202).json({ message: "If the number can be verified, a code has been sent to WhatsApp." });
});

app.post("/api/v1/patient/auth/verify-code", async (request, response) => {
  const parsed = otpVerifySchema.safeParse(request.body);
  const mobile = parsed.success ? normalizeE164Phone(parsed.data.mobile) : null;
  const clinic = await getPublicClinic();
  if (!parsed.success || !mobile || !clinic) {
    response.status(400).json({ error: "Enter the phone number and six-digit verification code." });
    return;
  }

  const now = new Date();
  const challenge = await prisma.patientOtpChallenge.findFirst({
    where: {
      clinicId: clinic.id,
      mobile,
      usedAt: null,
      expiresAt: { gt: now },
      attempts: { lt: 5 }
    },
    orderBy: { createdAt: "desc" }
  });
  if (!challenge) {
    response.status(400).json({ error: "The verification code is invalid or expired. Request a new code." });
    return;
  }

  let codeMatches = false;
  try {
    codeMatches = verifyOtpHash(mobile, parsed.data.code, challenge.codeHash);
  } catch {
    response.status(503).json({ error: "Patient verification is not configured. Please contact the clinic." });
    return;
  }

  if (!codeMatches) {
    await prisma.patientOtpChallenge.updateMany({
      where: { id: challenge.id, attempts: challenge.attempts, usedAt: null },
      data: { attempts: { increment: 1 } }
    });
    response.status(400).json({ error: "The verification code is invalid or expired. Request a new code." });
    return;
  }

  const consumed = await prisma.patientOtpChallenge.updateMany({
    where: { id: challenge.id, attempts: challenge.attempts, usedAt: null },
    data: { usedAt: now }
  });
  if (consumed.count !== 1) {
    response.status(400).json({ error: "The verification code has already been used. Request a new code." });
    return;
  }

  const matchingPatients = await prisma.patient.findMany({
    where: {
      clinicId: clinic.id,
      AND: [notDeletedFilter(), { OR: [{ mobile }, { whatsapp: mobile }] }]
    },
    select: { id: true },
    take: 3
  });
  const caseMatch = parsed.data.patientNumber
    ? await prisma.patient.findFirst({
        where: {
          clinicId: clinic.id,
          patientNumber: parsed.data.patientNumber,
          AND: [notDeletedFilter(), { OR: [{ mobile }, { whatsapp: mobile }] }]
        },
        select: { id: true }
      })
    : null;
  const patientId = parsed.data.patientNumber
    ? caseMatch?.id ?? null
    : matchingPatients.length === 1 ? matchingPatients[0].id : null;
  const requiresClinicAssistance = parsed.data.patientNumber
    ? !caseMatch
    : matchingPatients.length > 1;
  if (patientId) {
    await prisma.patient.update({
      where: { id: patientId },
      data: { whatsappOtpConsentAt: challenge.consentAt }
    });
  }
  const token = createOpaqueToken();
  await prisma.patientPortalSession.create({
    data: {
      clinicId: clinic.id,
      mobile,
      patientId,
      tokenHash: hashToken(token),
      expiresAt: new Date(Date.now() + patientSessionLifetimeDays * 24 * 60 * 60_000),
      requiresClinicAssistance
    }
  });

  setPatientSessionCookie(response, token);
  response.setHeader("Cache-Control", "no-store");
  response.json({
    patientExists: patientId !== null,
    requiresClinicAssistance,
    clinicName: clinic.name
  });
});

app.post("/api/v1/patient/auth/logout", async (request, response) => {
  const token = readPatientSessionToken(request);
  if (token) {
    await prisma.patientPortalSession.updateMany({
      where: { tokenHash: hashToken(token), revokedAt: null },
      data: { revokedAt: new Date() }
    });
  }
  clearPatientSessionCookie(response);
  response.status(204).end();
});

app.get("/api/v1/patient/auth/session", async (request, response) => {
  const session = await getValidPatientPortalSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Verify your WhatsApp number to continue." });
    return;
  }
  response.setHeader("Cache-Control", "no-store");
  response.json({
    patientExists: Boolean(session.patientId),
    requiresClinicAssistance: session.requiresClinicAssistance
  });
});

app.get("/api/v1/patient/portal", async (request, response) => {
  const session = await getValidPatientPortalSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Verify your WhatsApp number to continue." });
    return;
  }
  if (session.requiresClinicAssistance || !session.patientId) {
    response.status(403).json({
      error: session.requiresClinicAssistance
        ? "Please contact the clinic to safely link your records."
        : "No existing patient record was found. Book an appointment to create your clinic record."
    });
    return;
  }

  const patient = await prisma.patient.findFirst({
    where: { id: session.patientId, clinicId: session.clinicId, ...notDeletedFilter() },
    include: {
      assignments: {
        orderBy: { startedAt: "desc" },
        include: { doctor: { include: { user: { select: { fullName: true } } } } }
      },
      appointments: {
        orderBy: { startsAt: "desc" },
        take: 100,
        include: {
          doctor: { include: { user: { select: { fullName: true } } } },
          queueTokens: { orderBy: { createdAt: "desc" }, take: 1 }
        }
      },
      medicalHistory: { orderBy: { recordedAt: "desc" }, take: 100 },
      diagnoses: {
        orderBy: { diagnosedAt: "desc" },
        take: 100,
        include: { doctor: { include: { user: { select: { fullName: true } } } } }
      },
      dentalChart: {
        include: {
          toothConditions: {
            orderBy: [{ recordedAt: "desc" }, { createdAt: "desc" }],
            take: 200,
            include: { recordedBy: { select: { fullName: true } } }
          }
        }
      },
      treatmentPlans: {
        orderBy: { proposedAt: "desc" },
        take: 100,
        include: {
          doctor: { include: { user: { select: { fullName: true } } } },
          items: true
        }
      },
      treatmentSessions: {
        orderBy: { startedAt: "desc" },
        take: 100,
        include: {
          doctor: { include: { user: { select: { fullName: true } } } },
          treatment: { select: { name: true } }
        }
      },
      prescriptions: {
        orderBy: { issuedAt: "desc" },
        take: 100,
        include: {
          doctor: { include: { user: { select: { fullName: true } } } },
          items: true
        }
      },
      invoices: {
        where: { ...notDeletedFilter(), status: { in: ["ISSUED", "PARTIALLY_PAID"] } },
        orderBy: { issuedAt: "desc" },
        include: {
          items: true,
          payments: {
            where: { status: "SUCCEEDED" },
            include: { refunds: { where: { status: "SUCCEEDED" } } }
          }
        }
      }
    }
  });
  if (!patient) {
    response.status(404).json({ error: "Patient record not found." });
    return;
  }

  const invoices = patient.invoices.map((invoice) => {
    const paidMinor = invoice.payments.reduce(
      (total, payment) => total + payment.amountMinor -
        payment.refunds.reduce((refunded, refund) => refunded + refund.amountMinor, 0),
      0
    );
    return {
      id: invoice.id,
      invoiceNumber: invoice.invoiceNumber,
      status: invoice.status,
      currency: invoice.currency,
      totalMinor: invoice.totalMinor,
      remainingMinor: Math.max(0, invoice.totalMinor - paidMinor),
      dueAt: invoice.dueAt,
      items: invoice.items.map((item) => ({
        id: item.id,
        description: item.description,
        lineTotalMinor: item.lineTotalMinor
      }))
    };
  });
  response.setHeader("Cache-Control", "no-store");
  response.json({
    clinic: {
      name: session.clinic.name,
      brandName: session.clinic.brandName || session.clinic.name,
      logoUrl: session.clinic.logoUrl,
      phone: session.clinic.phone,
      address: session.clinic.address,
      timezone: session.clinic.timezone
    },
    patient: {
      id: patient.id,
      patientNumber: patient.patientNumber,
      fullName: patient.fullName,
      mobile: patient.mobile
    },
    doctors: patient.assignments.map((assignment) => ({
      name: assignment.doctor.user.fullName,
      specialization: assignment.doctor.specialization,
      isCurrent: assignment.isCurrent,
      startedAt: assignment.startedAt,
      endedAt: assignment.endedAt
    })),
    appointments: patient.appointments.map((appointment) => ({
      id: appointment.id,
      startsAt: appointment.startsAt,
      endsAt: appointment.endsAt,
      status: appointment.status,
      doctor: { user: { fullName: appointment.doctor.user.fullName } },
      queueTokens: appointment.queueTokens.map((token) => ({
        tokenNumber: token.tokenNumber,
        status: token.status
      }))
    })),
    medicalHistory: patient.medicalHistory.map((entry) => ({
      id: entry.id,
      category: entry.category,
      details: entry.details,
      recordedAt: entry.recordedAt
    })),
    diagnoses: patient.diagnoses.map((diagnosis) => ({
      id: diagnosis.id,
      description: diagnosis.description,
      diagnosedAt: diagnosis.diagnosedAt,
      doctor: { user: { fullName: diagnosis.doctor.user.fullName } }
    })),
    dentalChart: patient.dentalChart ? {
      toothConditions: patient.dentalChart.toothConditions.map((condition) => ({
        id: condition.id,
        toothNumber: condition.toothNumber,
        condition: condition.condition,
        surface: condition.surface,
        notes: condition.notes,
        recordedAt: condition.recordedAt,
        recordedBy: { fullName: condition.recordedBy.fullName }
      }))
    } : null,
    treatmentPlans: patient.treatmentPlans.map((plan) => ({
      id: plan.id,
      title: plan.title,
      notes: plan.notes,
      status: plan.status,
      proposedAt: plan.proposedAt,
      doctor: { user: { fullName: plan.doctor.user.fullName } },
      items: plan.items.map((item) => ({
        id: item.id,
        description: item.description,
        toothNumber: item.toothNumber,
        unitPriceMinor: item.unitPriceMinor
      }))
    })),
    treatmentSessions: patient.treatmentSessions.map((item) => ({
      id: item.id,
      startedAt: item.startedAt,
      endedAt: item.endedAt,
      notes: item.notes,
      doctor: { user: { fullName: item.doctor.user.fullName } },
      treatment: item.treatment
    })),
    prescriptions: patient.prescriptions.map((prescription) => ({
      id: prescription.id,
      issuedAt: prescription.issuedAt,
      notes: prescription.notes,
      doctor: { user: { fullName: prescription.doctor.user.fullName } },
      items: prescription.items.map((item) => ({
        id: item.id,
        medicationName: item.medicationName,
        dosage: item.dosage,
        frequency: item.frequency,
        duration: item.duration,
        instructions: item.instructions
      }))
    })),
    invoices
  });
});

app.post("/api/v1/public/appointments", async (request, response) => {
  const parsed = publicBookingSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter your name and mobile number, then choose a doctor and available time." });
    return;
  }
  const clinic = await getPublicClinic();
  if (!clinic) {
    response.status(503).json({ error: "Clinic booking is unavailable." });
    return;
  }

  const startsAt = new Date(parsed.data.startsAt);
  if (startsAt <= new Date() || startsAt.getTime() > Date.now() + 90 * 24 * 60 * 60_000) {
    response.status(400).json({ error: "Choose an appointment in the next 90 days." });
    return;
  }

  const doctor = await prisma.doctor.findFirst({
    where: {
      id: parsed.data.doctorId,
      clinicId: clinic.id,
      ...notDeletedFilter(),
      isAvailable: true,
      user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
    },
    include: { availabilities: { where: { isActive: true } } }
  });
  if (!doctor) {
    response.status(400).json({ error: "The selected doctor is not available for booking." });
    return;
  }

  const localStart = getLocalDateParts(startsAt, clinic.timezone);
  const startMinute = Number(localStart.time.slice(0, 2)) * 60 + Number(localStart.time.slice(3, 5));
  const matchingSchedule = doctor.availabilities.some((item) => {
    const [startHour, startMinuteOfHour] = item.startTime.split(":").map(Number);
    const [endHour, endMinuteOfHour] = item.endTime.split(":").map(Number);
    const windowStart = startHour * 60 + startMinuteOfHour;
    const windowEnd = endHour * 60 + endMinuteOfHour;
    return item.dayOfWeek === localStart.dayOfWeek &&
      startMinute >= windowStart &&
      (startMinute - windowStart) % doctor.consultationDuration === 0 &&
      startMinute + doctor.consultationDuration <= windowEnd;
  });
  if (!matchingSchedule || startsAt.getSeconds() !== 0 || startsAt.getMilliseconds() !== 0) {
    response.status(400).json({ error: "That time is outside this doctor's bookable hours." });
    return;
  }

  const endsAt = new Date(startsAt.getTime() + doctor.consultationDuration * 60_000);
  try {
    const appointment = await prisma.$transaction(async (transaction) => {
      const conflict = await transaction.appointment.findFirst({
        where: {
          clinicId: clinic.id,
          doctorId: doctor.id,
          status: { not: "CANCELLED" },
          startsAt: { lt: endsAt },
          endsAt: { gt: startsAt }
        },
        select: { id: true }
      });
      if (conflict) {
        throw new BookingConflictError();
      }
      const leave = await transaction.doctorLeave.findFirst({
        where: {
          clinicId: clinic.id,
          doctorId: doctor.id,
          startsAt: { lt: endsAt },
          endsAt: { gt: startsAt }
        },
        select: { id: true }
      });
      if (leave) {
        throw new BookingConflictError();
      }

      const matchingPatients = await transaction.patient.findMany({
        where: {
          clinicId: clinic.id,
          AND: [notDeletedFilter(), { OR: [{ mobile: parsed.data.mobile }, { whatsapp: parsed.data.mobile }] }]
        },
        select: { id: true },
        take: 2
      });
      if (matchingPatients.length > 1) {
        throw new AmbiguousPatientMatchError();
      }

      let patientId = matchingPatients[0]?.id;
      if (!patientId) {
        const patientNumber = `P-${randomBytes(6).toString("hex").toUpperCase()}`;
        const patient = await transaction.patient.create({
          data: {
            clinicId: clinic.id,
            patientNumber,
            fullName: parsed.data.fullName,
            mobile: parsed.data.mobile,
            whatsapp: parsed.data.mobile
          },
          select: { id: true }
        });
        patientId = patient.id;
        await transaction.patientDoctorAssignment.create({
          data: { clinicId: clinic.id, patientId, doctorId: doctor.id, reason: "Public appointment request" }
        });
      }

      const created = await transaction.appointment.create({
        data: {
          clinicId: clinic.id,
          patientId,
          doctorId: doctor.id,
          startsAt,
          endsAt,
          status: "PENDING",
          reason: parsed.data.reason || null
        },
        include: { doctor: { include: { user: { select: { fullName: true } } } } }
      });
      await transaction.appointmentSlotClaim.create({
        data: { clinicId: clinic.id, doctorId: doctor.id, startsAt, appointmentId: created.id }
      });
      return created;
    });

    response.setHeader("Cache-Control", "no-store");
    response.status(201).json({
      appointment: {
        id: appointment.id,
        startsAt: appointment.startsAt,
        endsAt: appointment.endsAt,
        status: appointment.status,
        doctorName: appointment.doctor.user.fullName
      }
    });
  } catch (error) {
    if (error instanceof BookingConflictError || isUniqueConstraintError(error) || isTransactionConflict(error)) {
      response.status(409).json({ error: "That time was just booked. Please choose another available time." });
      return;
    }
    if (error instanceof AmbiguousPatientMatchError) {
      response.status(409).json({ error: "Please contact the clinic to safely match this booking to a patient record." });
      return;
    }
    throw error;
  }
});

app.post("/api/v1/patient/invoices/:invoiceId/payment-order", async (request, response) => {
  const session = await getValidPatientPortalSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Verify your WhatsApp number to continue." });
    return;
  }
  if (!session.patientId || session.requiresClinicAssistance) {
    response.status(403).json({ error: "A verified patient account is required to pay an invoice." });
    return;
  }
  if (!process.env.RAZORPAY_KEY_ID?.trim() || !process.env.RAZORPAY_KEY_SECRET?.trim()) {
    response.status(503).json({ error: "Online payments are not configured. Please contact the clinic." });
    return;
  }

  const invoice = await prisma.invoice.findFirst({
    where: {
      id: request.params.invoiceId,
      clinicId: session.clinicId,
      patientId: session.patientId,
      ...notDeletedFilter(),
      status: { in: ["ISSUED", "PARTIALLY_PAID"] }
    },
    include: {
      payments: {
        where: { status: "SUCCEEDED" },
        include: { refunds: { where: { status: "SUCCEEDED" } } }
      }
    }
  });
  if (!invoice) {
    response.status(404).json({ error: "Invoice not found or not payable." });
    return;
  }
  if (invoice.currency !== "INR") {
    response.status(400).json({ error: "This invoice currency cannot be paid through the configured gateway." });
    return;
  }
  if (invoice.pendingPaymentId && invoice.pendingPaymentExpiresAt && invoice.pendingPaymentExpiresAt > new Date()) {
    response.status(409).json({ error: "A checkout for this invoice is already in progress. Try again after it expires." });
    return;
  }

  const paidMinor = invoice.payments.reduce(
    (total, payment) => total + payment.amountMinor -
      payment.refunds.reduce((refunded, refund) => refunded + refund.amountMinor, 0),
    0
  );
  const remainingMinor = Math.max(0, invoice.totalMinor - paidMinor);
  if (remainingMinor <= 0) {
    response.status(409).json({ error: "This invoice has no remaining balance." });
    return;
  }

  let payment: { id: string };
  try {
    payment = await prisma.$transaction(async (transaction) => {
      if (invoice.pendingPaymentId) {
        await transaction.payment.updateMany({
          where: { id: invoice.pendingPaymentId, status: "PENDING" },
          data: { status: "FAILED" }
        });
      }
      const created = await transaction.payment.create({
        data: {
          clinicId: session.clinicId!,
          patientId: session.patientId!,
          invoiceId: invoice.id,
          amountMinor: remainingMinor,
          currency: invoice.currency,
          method: "RAZORPAY",
          status: "PENDING"
        }
      });
      const lock = await transaction.invoice.updateMany({
        where: { id: invoice.id, clinicId: session.clinicId!, pendingPaymentId: invoice.pendingPaymentId },
        data: {
          pendingPaymentId: created.id,
          pendingPaymentExpiresAt: new Date(Date.now() + 20 * 60_000)
        }
      });
      if (lock.count !== 1) {
        throw new PaymentInProgressError();
      }
      return created;
    });
  } catch (error) {
    if (error instanceof PaymentInProgressError || isUniqueConstraintError(error) || isTransactionConflict(error)) {
      response.status(409).json({ error: "A checkout for this invoice is already in progress. Please retry shortly." });
      return;
    }
    throw error;
  }
  let order: Awaited<ReturnType<typeof createRazorpayOrder>>;
  try {
    order = await createRazorpayOrder(remainingMinor, payment.id);
  } catch (error) {
    await prisma.$transaction([
      prisma.payment.update({ where: { id: payment.id }, data: { status: "FAILED" } }),
      prisma.invoice.updateMany({
        where: { id: invoice.id, pendingPaymentId: payment.id },
        data: { pendingPaymentId: null, pendingPaymentExpiresAt: null }
      })
    ]);
    console.error("Razorpay order creation failed:", error instanceof Error ? error.message : "Unknown error");
    response.status(503).json({ error: "Online payment could not be started. Please contact the clinic." });
    return;
  }

  await prisma.payment.update({
    where: { id: payment.id },
    data: { providerOrderId: order.id }
  });
  response.setHeader("Cache-Control", "no-store");
  response.status(201).json({
    keyId: process.env.RAZORPAY_KEY_ID,
    orderId: order.id,
    amount: order.amount,
    currency: order.currency,
    invoiceNumber: invoice.invoiceNumber
  });
});

app.post("/api/v1/patient/payments/verify", async (request, response) => {
  const session = await getValidPatientPortalSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Verify your WhatsApp number to continue." });
    return;
  }
  if (!session.patientId) {
    response.status(403).json({ error: "A verified patient account is required." });
    return;
  }
  const patientId = session.patientId;
  const parsed = razorpayVerificationSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "The payment verification details are invalid." });
    return;
  }

  let validSignature = false;
  try {
    validSignature = verifyRazorpaySignature(
      parsed.data.orderId,
      parsed.data.paymentId,
      parsed.data.signature
    );
  } catch {
    response.status(503).json({ error: "Online payment verification is not configured." });
    return;
  }
  if (!validSignature) {
    response.status(400).json({ error: "The payment signature could not be verified." });
    return;
  }

  const payment = await prisma.payment.findFirst({
    where: {
      clinicId: session.clinicId,
      patientId,
      providerOrderId: parsed.data.orderId
    }
  });
  if (!payment) {
    response.status(404).json({ error: "Payment order not found." });
    return;
  }
  if (payment.status === "FAILED") {
    response.status(409).json({ error: "This payment order has expired. Start a new checkout." });
    return;
  }

  await prisma.$transaction(async (transaction) => {
    await transaction.payment.updateMany({
      where: { id: payment.id, status: "PENDING" },
      data: {
        status: "SUCCEEDED",
        providerReference: parsed.data.paymentId,
        paidAt: new Date()
      }
    });
    if (payment.invoiceId) {
      const invoice = await transaction.invoice.findFirst({
        where: { id: payment.invoiceId, clinicId: session.clinicId, patientId },
        include: {
          payments: {
            where: { status: "SUCCEEDED" },
            include: { refunds: { where: { status: "SUCCEEDED" } } }
          }
        }
      });
      if (invoice) {
        const paid = invoice.payments.reduce(
          (total, item) => total + item.amountMinor -
            item.refunds.reduce((refunded, refund) => refunded + refund.amountMinor, 0),
          0
        );
        await transaction.invoice.update({
          where: { id: invoice.id },
          data: { status: paid >= invoice.totalMinor ? "PAID" : "PARTIALLY_PAID" }
        });
        await transaction.invoice.updateMany({
          where: { id: invoice.id, pendingPaymentId: payment.id },
          data: { pendingPaymentId: null, pendingPaymentExpiresAt: null }
        });
      }
    }
  });

  response.setHeader("Cache-Control", "no-store");
  response.json({ status: "verified" });
});

app.post("/api/v1/webhooks/razorpay", async (request, response) => {
  const signature = request.headers["x-razorpay-signature"];
  if (typeof signature !== "string" || !request.rawBody) {
    response.status(400).json({ error: "A signed Razorpay webhook is required." });
    return;
  }

  let signatureIsValid: boolean;
  try {
    signatureIsValid = verifyRazorpayWebhookSignature(request.rawBody, signature);
  } catch {
    response.status(503).json({ error: "Razorpay webhook verification is not configured." });
    return;
  }
  if (!signatureIsValid) {
    response.status(400).json({ error: "Webhook signature is invalid." });
    return;
  }

  const body: unknown = request.body;
  if (!isRecord(body) || !["payment.captured", "payment.failed"].includes(String(body.event))) {
    response.status(200).json({ status: "ignored" });
    return;
  }
  const payload = body.payload;
  if (!isRecord(payload) || !isRecord(payload.payment) || !isRecord(payload.payment.entity)) {
    response.status(400).json({ error: "Razorpay payment event payload is invalid." });
    return;
  }
  const paymentEntity = payload.payment.entity;
  const eventOrderId = typeof paymentEntity.order_id === "string" ? paymentEntity.order_id : null;
  const eventPaymentId = typeof paymentEntity.id === "string" ? paymentEntity.id : null;
  const eventAmount = typeof paymentEntity.amount === "number" ? paymentEntity.amount : null;
  const eventCurrency = typeof paymentEntity.currency === "string" ? paymentEntity.currency : null;
  if (!eventOrderId || !eventPaymentId || eventAmount === null || !eventCurrency) {
    response.status(400).json({ error: "Razorpay payment event is missing required payment details." });
    return;
  }

  const paymentMatches: { providerOrderId?: string; id?: string }[] = [
    { providerOrderId: eventOrderId }
  ];
  if (isRecord(paymentEntity.notes) && typeof paymentEntity.notes.internalPaymentId === "string") {
    paymentMatches.push({ id: paymentEntity.notes.internalPaymentId });
  }
  const payment = await prisma.payment.findFirst({
    where: { OR: paymentMatches, method: "RAZORPAY" }
  });
  if (!payment) {
    response.status(404).json({ error: "Payment order not found." });
    return;
  }
  if (payment.amountMinor !== eventAmount || payment.currency !== eventCurrency) {
    response.status(400).json({ error: "Razorpay payment amount does not match the invoice." });
    return;
  }

  if (body.event === "payment.failed") {
    await prisma.$transaction(async (transaction) => {
      await transaction.payment.updateMany({
        where: { id: payment.id, status: "PENDING" },
        data: { status: "FAILED" }
      });
      if (payment.invoiceId) {
        await transaction.invoice.updateMany({
          where: { id: payment.invoiceId, pendingPaymentId: payment.id },
          data: { pendingPaymentId: null, pendingPaymentExpiresAt: null }
        });
      }
    });
    response.status(200).json({ status: "processed" });
    return;
  }

  await prisma.$transaction(async (transaction) => {
    await transaction.payment.updateMany({
      where: { id: payment.id, status: "PENDING" },
      data: {
        status: "SUCCEEDED",
        providerReference: eventPaymentId,
        paidAt: new Date()
      }
    });
    if (payment.invoiceId) {
      const invoice = await transaction.invoice.findFirst({
        where: { id: payment.invoiceId, clinicId: payment.clinicId, patientId: payment.patientId },
        include: {
          payments: {
            where: { status: "SUCCEEDED" },
            include: { refunds: { where: { status: "SUCCEEDED" } } }
          }
        }
      });
      if (invoice) {
        const paid = invoice.payments.reduce(
          (total, item) => total + item.amountMinor -
            item.refunds.reduce((refunded, refund) => refunded + refund.amountMinor, 0),
          0
        );
        await transaction.invoice.update({
          where: { id: invoice.id },
          data: { status: paid >= invoice.totalMinor ? "PAID" : "PARTIALLY_PAID" }
        });
        await transaction.invoice.updateMany({
          where: { id: invoice.id, pendingPaymentId: payment.id },
          data: { pendingPaymentId: null, pendingPaymentExpiresAt: null }
        });
      }
    }
  });

  response.status(200).json({ status: "processed" });
});

app.post("/api/v1/admin/staff-invites", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }

  const isClinicAdmin = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  if (!isClinicAdmin || !session.user.clinicId) {
    response.status(403).json({ error: "Clinic administrator access is required." });
    return;
  }

  const parsed = staffInviteSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a valid name, email, and staff role." });
    return;
  }

  const clinicId = session.user.clinicId;
  const existingUser = await prisma.user.findUnique({
    where: { clinicId_email: { clinicId, email: parsed.data.email } }
  });
  if (existingUser) {
    response.status(409).json({ error: "An account with this email already exists in the clinic." });
    return;
  }

  const role = await prisma.role.findUnique({
    where: { clinicId_code: { clinicId, code: parsed.data.role } }
  });
  if (!role) {
    response.status(500).json({ error: "The requested staff role is not configured." });
    return;
  }

  const token = createOpaqueToken();
  const expiresAt = new Date(Date.now() + inviteLifetimeHours * 60 * 60 * 1000);
  const user = await prisma.$transaction(async (transaction) => {
    const newUser = await transaction.user.create({
      data: {
        clinicId,
        email: parsed.data.email,
        fullName: parsed.data.fullName,
        status: "INVITED"
      }
    });

    await transaction.userRole.create({
      data: { clinicId, userId: newUser.id, roleId: role.id }
    });

    if (parsed.data.role === "DOCTOR") {
      await transaction.doctor.create({
        data: {
          clinicId,
          userId: newUser.id,
          specialization: parsed.data.specialization || null,
          registrationNumber: parsed.data.registrationNumber || null,
          consultationDuration: parsed.data.consultationDuration ?? 30
        }
      });
    }

    await transaction.accountInvite.create({
      data: {
        clinicId,
        userId: newUser.id,
        tokenHash: hashToken(token),
        expiresAt
      }
    });

    return newUser;
  });

  const activationUrl = new URL("/activate", frontendOrigin);
  activationUrl.searchParams.set("token", token);
  response.status(201).json({
    user: { id: user.id, fullName: user.fullName, email: user.email, role: parsed.data.role },
    activationUrl: activationUrl.toString(),
    expiresAt
  });
});

app.get("/api/v1/admin/overview", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const isClinicAdmin = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  if (!isClinicAdmin || !session.user.clinicId) {
    response.status(403).json({ error: "Clinic administrator access is required." });
    return;
  }

  const clinicId = session.user.clinicId;
  const [patientCount, doctors, assignments, appointmentGroups, recentBookings, payments, invoices] =
    await Promise.all([
      prisma.patient.count({ where: { clinicId, ...notDeletedFilter() } }),
      prisma.doctor.findMany({
        where: {
          clinicId,
          ...notDeletedFilter(),
          user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
        },
        select: {
          id: true,
          specialization: true,
          registrationNumber: true,
          isAvailable: true,
          user: { select: { fullName: true, email: true, phone: true } }
        },
        orderBy: { createdAt: "asc" }
      }),
      prisma.patientDoctorAssignment.findMany({
        where: {
          clinicId,
          isCurrent: true,
          patient: { is: { clinicId, ...notDeletedFilter() } }
        },
        select: { doctorId: true, patientId: true }
      }),
      prisma.appointment.groupBy({
        by: ["doctorId", "status"],
        where: { clinicId },
        _count: { _all: true }
      }),
      prisma.appointment.findMany({
        where: { clinicId },
        orderBy: { startsAt: "desc" },
        take: 30,
        include: {
          patient: { select: { id: true, patientNumber: true, fullName: true, mobile: true } },
          doctor: { include: { user: { select: { fullName: true } } } }
        }
      }),
      prisma.payment.findMany({
        where: { clinicId, status: { in: ["SUCCEEDED", "REFUNDED", "PARTIALLY_REFUNDED"] } },
        select: {
          amountMinor: true,
          currency: true,
          method: true,
          refunds: { where: { status: "SUCCEEDED" }, select: { amountMinor: true } }
        }
      }),
      prisma.invoice.findMany({
        where: {
          clinicId,
          status: { in: ["ISSUED", "PARTIALLY_PAID"] },
          ...notDeletedFilter()
        },
        select: {
          id: true,
          invoiceNumber: true,
          currency: true,
          totalMinor: true,
          dueAt: true,
          patient: { select: { id: true, patientNumber: true, fullName: true, mobile: true } },
          payments: {
            where: { status: { in: ["SUCCEEDED", "REFUNDED", "PARTIALLY_REFUNDED"] } },
            select: {
              amountMinor: true,
              refunds: { where: { status: "SUCCEEDED" }, select: { amountMinor: true } }
            }
          }
        }
      })
    ]);

  const revenue = new Map<string, { currency: string; totalMinor: number; cashMinor: number; onlineMinor: number; otherMinor: number }>();
  for (const payment of payments) {
    const refundedMinor = payment.refunds.reduce((sum, refund) => sum + refund.amountMinor, 0);
    const netMinor = Math.max(0, payment.amountMinor - refundedMinor);
    const totals = revenue.get(payment.currency) ?? {
      currency: payment.currency,
      totalMinor: 0,
      cashMinor: 0,
      onlineMinor: 0,
      otherMinor: 0
    };
    totals.totalMinor += netMinor;
    if (payment.method === "CASH") {
      totals.cashMinor += netMinor;
    } else if (["UPI", "CARD", "RAZORPAY"].includes(payment.method)) {
      totals.onlineMinor += netMinor;
    } else {
      totals.otherMinor += netMinor;
    }
    revenue.set(payment.currency, totals);
  }

  const dueByPatientCurrency = new Map<string, {
    patientId: string;
    patientNumber: string;
    fullName: string;
    mobile: string;
    currency: string;
    amountMinor: number;
    invoiceCount: number;
  }>();
  const openInvoices: {
    id: string;
    invoiceNumber: string;
    currency: string;
    dueAt: Date | null;
    remainingMinor: number;
    patient: { id: string; patientNumber: string; fullName: string; mobile: string };
  }[] = [];
  for (const invoice of invoices) {
    const paidMinor = invoice.payments.reduce(
      (total, payment) => total + Math.max(
        0,
        payment.amountMinor - payment.refunds.reduce((sum, refund) => sum + refund.amountMinor, 0)
      ),
      0
    );
    const remainingMinor = Math.max(0, invoice.totalMinor - paidMinor);
    if (remainingMinor === 0) {
      continue;
    }
    openInvoices.push({
      id: invoice.id,
      invoiceNumber: invoice.invoiceNumber,
      currency: invoice.currency,
      dueAt: invoice.dueAt,
      remainingMinor,
      patient: invoice.patient
    });
    const key = `${invoice.patient.id}:${invoice.currency}`;
    const due = dueByPatientCurrency.get(key) ?? {
      patientId: invoice.patient.id,
      patientNumber: invoice.patient.patientNumber,
      fullName: invoice.patient.fullName,
      mobile: invoice.patient.mobile,
      currency: invoice.currency,
      amountMinor: 0,
      invoiceCount: 0
    };
    due.amountMinor += remainingMinor;
    due.invoiceCount += 1;
    dueByPatientCurrency.set(key, due);
  }

  const appointmentCounts = new Map<string, number>();
  const doctorAppointmentCounts = new Map<string, { total: number; pending: number }>();
  for (const group of appointmentGroups) {
    appointmentCounts.set(group.status, (appointmentCounts.get(group.status) ?? 0) + group._count._all);
    const counts = doctorAppointmentCounts.get(group.doctorId) ?? { total: 0, pending: 0 };
    counts.total += group._count._all;
    if (group.status === "PENDING") {
      counts.pending += group._count._all;
    }
    doctorAppointmentCounts.set(group.doctorId, counts);
  }

  const patientsByDoctor = new Map<string, Set<string>>();
  for (const assignment of assignments) {
    const patientIds = patientsByDoctor.get(assignment.doctorId) ?? new Set<string>();
    patientIds.add(assignment.patientId);
    patientsByDoctor.set(assignment.doctorId, patientIds);
  }

  const duePatients = [...dueByPatientCurrency.values()].sort((left, right) => right.amountMinor - left.amountMinor);
  const byCurrency = new Map<string, { currency: string; totalMinor: number; patientIds: Set<string> }>();
  for (const due of duePatients) {
    const total = byCurrency.get(due.currency) ?? { currency: due.currency, totalMinor: 0, patientIds: new Set<string>() };
    total.totalMinor += due.amountMinor;
    total.patientIds.add(due.patientId);
    byCurrency.set(due.currency, total);
  }

  response.setHeader("Cache-Control", "no-store");
  response.json({
    totalPatients: patientCount,
    revenue: [...revenue.values()],
    outstanding: {
      currencies: [...byCurrency.values()].map(({ currency, totalMinor, patientIds }) => ({
        currency,
        totalMinor,
        patientCount: patientIds.size
      })),
      patients: duePatients.slice(0, 100),
      hasMorePatients: duePatients.length > 100,
      invoices: openInvoices.sort((left, right) => right.remainingMinor - left.remainingMinor).slice(0, 100),
      hasMoreInvoices: openInvoices.length > 100
    },
    appointments: {
      total: [...appointmentCounts.values()].reduce((total, count) => total + count, 0),
      byStatus: [...appointmentCounts.entries()].map(([status, count]) => ({ status, count }))
    },
    doctors: doctors.map((doctor) => ({
      id: doctor.id,
      fullName: doctor.user.fullName,
      email: doctor.user.email,
      phone: doctor.user.phone,
      specialization: doctor.specialization,
      registrationNumber: doctor.registrationNumber,
      isAvailable: doctor.isAvailable,
      patientCount: patientsByDoctor.get(doctor.id)?.size ?? 0,
      appointmentCount: doctorAppointmentCounts.get(doctor.id)?.total ?? 0,
      pendingBookings: doctorAppointmentCounts.get(doctor.id)?.pending ?? 0
    })),
    recentBookings: recentBookings.map((appointment) => ({
      id: appointment.id,
      startsAt: appointment.startsAt,
      status: appointment.status,
      reason: appointment.reason,
      patient: appointment.patient,
      doctorName: appointment.doctor.user.fullName
    }))
  });
});

app.post("/api/v1/admin/invoices/:invoiceId/cash-payment", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canRecordCash = session.user.userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "RECEPTIONIST"].includes(role.code)
  );
  const clinicId = session.user.clinicId;
  if (!clinicId || !canRecordCash) {
    response.status(403).json({ error: "Clinic administrator or receptionist access is required." });
    return;
  }
  const parsed = cashPaymentSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a valid cash payment amount." });
    return;
  }

  try {
    const result = await prisma.$transaction(async (transaction) => {
      const invoice = await transaction.invoice.findFirst({
        where: {
          id: request.params.invoiceId,
          clinicId,
          status: { in: ["ISSUED", "PARTIALLY_PAID"] },
          ...notDeletedFilter()
        },
        include: {
          payments: {
            where: { status: { in: ["SUCCEEDED", "REFUNDED", "PARTIALLY_REFUNDED"] } },
            include: { refunds: { where: { status: "SUCCEEDED" } } }
          }
        }
      });
      if (!invoice) {
        throw new CashInvoiceUnavailableError("Invoice not found or no longer has a balance.");
      }
      if (invoice.pendingPaymentId && (!invoice.pendingPaymentExpiresAt || invoice.pendingPaymentExpiresAt > new Date())) {
        throw new CashInvoiceUnavailableError("An online payment is already in progress for this invoice.");
      }

      const paidMinor = invoice.payments.reduce(
        (total, payment) => total + Math.max(
          0,
          payment.amountMinor - payment.refunds.reduce((sum, refund) => sum + refund.amountMinor, 0)
        ),
        0
      );
      const remainingMinor = Math.max(0, invoice.totalMinor - paidMinor);
      if (parsed.data.amountMinor > remainingMinor) {
        throw new CashInvoiceUnavailableError("Cash payment cannot exceed the remaining invoice balance.");
      }

      const payment = await transaction.payment.create({
        data: {
          clinicId,
          patientId: invoice.patientId,
          invoiceId: invoice.id,
          recordedById: session.userId,
          amountMinor: parsed.data.amountMinor,
          currency: invoice.currency,
          method: "CASH",
          status: "SUCCEEDED",
          paidAt: new Date(),
          idempotencyKey: `cash-${randomBytes(16).toString("hex")}`
        },
        select: { id: true, amountMinor: true, currency: true, paidAt: true }
      });
      const newRemainingMinor = remainingMinor - parsed.data.amountMinor;
      await transaction.invoice.update({
        where: { id: invoice.id },
        data: {
          status: newRemainingMinor === 0 ? "PAID" : "PARTIALLY_PAID",
          pendingPaymentId: null,
          pendingPaymentExpiresAt: null
        }
      });
      return { payment, remainingMinor: newRemainingMinor };
    });

    response.status(201).json(result);
  } catch (error) {
    if (error instanceof CashInvoiceUnavailableError) {
      response.status(409).json({ error: error.message });
      return;
    }
    if (isUniqueConstraintError(error) || isTransactionConflict(error)) {
      response.status(409).json({ error: "This invoice changed while recording the payment. Refresh and try again." });
      return;
    }
    throw error;
  }
});

app.get("/api/v1/admin/clinic-settings", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId || !session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN")) {
    response.status(403).json({ error: "Clinic administrator access is required." });
    return;
  }

  const clinic = await prisma.clinic.findUnique({ where: { id: session.user.clinicId } });
  if (!clinic) {
    response.status(404).json({ error: "Clinic not found." });
    return;
  }
  response.json({
    settings: {
      name: clinic.name,
      brandName: clinic.brandName || clinic.name,
      logoUrl: clinic.logoUrl || "",
      phone: clinic.phone || "",
      email: clinic.email || "",
      address: clinic.address || "",
      timezone: clinic.timezone
    }
  });
});

app.put("/api/v1/admin/clinic-settings", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId || !session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN")) {
    response.status(403).json({ error: "Clinic administrator access is required." });
    return;
  }

  const parsed = clinicSettingsSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter valid clinic details and an HTTPS logo URL." });
    return;
  }
  if (!isValidTimeZone(parsed.data.timezone)) {
    response.status(400).json({ error: "Enter valid clinic details and an HTTPS logo URL." });
    return;
  }

  const clinic = await prisma.clinic.update({
    where: { id: session.user.clinicId },
    data: {
      name: parsed.data.name,
      brandName: parsed.data.brandName || null,
      logoUrl: parsed.data.logoUrl || null,
      phone: parsed.data.phone || null,
      email: parsed.data.email || null,
      address: parsed.data.address || null,
      timezone: parsed.data.timezone
    }
  });
  response.json({
    settings: {
      name: clinic.name,
      brandName: clinic.brandName || clinic.name,
      logoUrl: clinic.logoUrl || "",
      phone: clinic.phone || "",
      email: clinic.email || "",
      address: clinic.address || "",
      timezone: clinic.timezone
    }
  });
});

app.get("/api/v1/doctors/:doctorId/profile", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canEditAnyDoctor = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  if (
    !session.user.clinicId ||
    (!canEditAnyDoctor && getDoctorId(session.user) !== request.params.doctorId)
  ) {
    response.status(403).json({ error: "Only this doctor or a clinic administrator can edit this profile." });
    return;
  }

  const doctor = await prisma.doctor.findFirst({
    where: { id: request.params.doctorId, clinicId: session.user.clinicId, ...notDeletedFilter() },
    select: {
      id: true,
      specialization: true,
      registrationNumber: true,
      consultationDuration: true,
      prescriptionAccentColor: true,
      prescriptionFooter: true,
      user: { select: { fullName: true, phone: true } }
    }
  });
  if (!doctor) {
    response.status(404).json({ error: "Doctor not found in this clinic." });
    return;
  }
  response.json({
    profile: {
      ...doctor,
      specialization: doctor.specialization || "",
      registrationNumber: doctor.registrationNumber || "",
      prescriptionAccentColor: doctor.prescriptionAccentColor || "#168b8d",
      prescriptionFooter: doctor.prescriptionFooter || "",
      user: { ...doctor.user, phone: doctor.user.phone || "" }
    }
  });
});

app.put("/api/v1/doctors/:doctorId/profile", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canEditAnyDoctor = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  if (
    !session.user.clinicId ||
    (!canEditAnyDoctor && getDoctorId(session.user) !== request.params.doctorId)
  ) {
    response.status(403).json({ error: "Only this doctor or a clinic administrator can edit this profile." });
    return;
  }

  const parsed = doctorProfileSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter valid doctor details and prescription settings." });
    return;
  }
  const doctor = await prisma.doctor.findFirst({
    where: { id: request.params.doctorId, clinicId: session.user.clinicId, ...notDeletedFilter() },
    select: { id: true, userId: true }
  });
  if (!doctor) {
    response.status(404).json({ error: "Doctor not found in this clinic." });
    return;
  }

  const updated = await prisma.$transaction(async (transaction) => {
    await transaction.user.update({
      where: { id: doctor.userId },
      data: { fullName: parsed.data.fullName, phone: parsed.data.phone || null }
    });
    return transaction.doctor.update({
      where: { id: doctor.id },
      data: {
        specialization: parsed.data.specialization || null,
        registrationNumber: parsed.data.registrationNumber || null,
        consultationDuration: parsed.data.consultationDuration,
        prescriptionAccentColor: parsed.data.prescriptionAccentColor,
        prescriptionFooter: parsed.data.prescriptionFooter || null
      },
      select: {
        id: true,
        specialization: true,
        registrationNumber: true,
        consultationDuration: true,
        prescriptionAccentColor: true,
        prescriptionFooter: true,
        user: { select: { fullName: true, phone: true } }
      }
    });
  });
  response.json({
    profile: {
      ...updated,
      specialization: updated.specialization || "",
      registrationNumber: updated.registrationNumber || "",
      prescriptionAccentColor: updated.prescriptionAccentColor || "#168b8d",
      prescriptionFooter: updated.prescriptionFooter || "",
      user: { ...updated.user, phone: updated.user.phone || "" }
    }
  });
});

app.get("/api/v1/doctors", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId) {
    response.status(403).json({ error: "Clinic access is required." });
    return;
  }
  if (!hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const doctors = await prisma.doctor.findMany({
    where: {
      clinicId: session.user.clinicId,
      ...notDeletedFilter(),
      user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
    },
    select: {
      id: true,
      specialization: true,
      registrationNumber: true,
      consultationDuration: true,
      prescriptionAccentColor: true,
      prescriptionFooter: true,
      user: { select: { fullName: true, phone: true } }
    },
    orderBy: { createdAt: "asc" }
  });
  response.json({ doctors });
});

app.get("/api/v1/admin/doctors/:doctorId/availability", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canManageDoctor =
    session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN") ||
    getDoctorId(session.user) === request.params.doctorId;
  if (!session.user.clinicId || !canManageDoctor) {
    response.status(403).json({ error: "Only this doctor or a clinic administrator can edit availability." });
    return;
  }

  const doctor = await prisma.doctor.findFirst({
    where: { id: request.params.doctorId, clinicId: session.user.clinicId, ...notDeletedFilter() },
    select: { id: true, availabilities: { orderBy: [{ dayOfWeek: "asc" }, { startTime: "asc" }] } }
  });
  if (!doctor) {
    response.status(404).json({ error: "Doctor not found in this clinic." });
    return;
  }
  response.json({ availability: doctor.availabilities });
});

app.put("/api/v1/admin/doctors/:doctorId/availability", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canManageDoctor =
    session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN") ||
    getDoctorId(session.user) === request.params.doctorId;
  if (!session.user.clinicId || !canManageDoctor) {
    response.status(403).json({ error: "Only this doctor or a clinic administrator can edit availability." });
    return;
  }

  const parsed = availabilitySchema.safeParse(request.body);
  if (!parsed.success || parsed.data.availability.some((item) => item.startTime >= item.endTime)) {
    response.status(400).json({ error: "Enter valid weekly doctor hours with an end time after the start." });
    return;
  }
  const hoursByDay = new Map<number, { startTime: string; endTime: string }[]>();
  for (const item of parsed.data.availability) {
    const hours = hoursByDay.get(item.dayOfWeek) ?? [];
    if (hours.some((existing) => item.startTime < existing.endTime && item.endTime > existing.startTime)) {
      response.status(400).json({ error: "A doctor's hours cannot overlap on the same day." });
      return;
    }
    hours.push(item);
    hoursByDay.set(item.dayOfWeek, hours);
  }

  const doctor = await prisma.doctor.findFirst({
    where: { id: request.params.doctorId, clinicId: session.user.clinicId, ...notDeletedFilter() },
    select: { id: true }
  });
  if (!doctor) {
    response.status(404).json({ error: "Doctor not found in this clinic." });
    return;
  }

  const availability = await prisma.$transaction(async (transaction) => {
    await transaction.doctorAvailability.deleteMany({
      where: { clinicId: session.user.clinicId!, doctorId: doctor.id }
    });
    const created = [];
    for (const item of parsed.data.availability) {
      created.push(await transaction.doctorAvailability.create({
        data: { clinicId: session.user.clinicId!, doctorId: doctor.id, ...item }
      }));
    }
    return created;
  });
  response.json({ availability });
});

app.get("/api/v1/patients", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId) {
    response.status(403).json({ error: "Clinic access is required." });
    return;
  }
  if (!hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const isDoctor = session.user.userRoles.some(({ role }) => role.code === "DOCTOR");
  const doctorId = isDoctor ? session.user.doctor?.id : undefined;
  if (isDoctor && !doctorId) {
    response.status(403).json({ error: "Doctor profile is not configured." });
    return;
  }

  const patientAppointmentStatuses: (
    "PENDING" | "CONFIRMED" | "CHECKED_IN" | "IN_CONSULTATION" | "COMPLETED"
  )[] = [
    "PENDING",
    "CONFIRMED",
    "CHECKED_IN",
    "IN_CONSULTATION",
    "COMPLETED"
  ];
  const search = typeof request.query.search === "string" ? request.query.search.trim().slice(0, 100) : "";
  const patients = await prisma.patient.findMany({
    where: {
      clinicId: session.user.clinicId,
      AND: [
        notDeletedFilter(),
        ...(isDoctor
          ? [{
              OR: [
                { assignments: { some: { clinicId: session.user.clinicId, doctorId, isCurrent: true } } },
                {
                  appointments: {
                    some: {
                      clinicId: session.user.clinicId,
                      doctorId,
                      status: { in: patientAppointmentStatuses }
                    }
                  }
                }
              ]
            }]
          : []),
        ...(search
          ? [{
              OR: [
                { fullName: { startsWith: search } },
                { patientNumber: { startsWith: search } },
                { mobile: { startsWith: search } }
              ]
            }]
          : [])
      ]
    },
    select: {
      id: true,
      patientNumber: true,
      fullName: true,
      mobile: true,
      assignments: {
        where: { isCurrent: true },
        select: { doctor: { select: { user: { select: { fullName: true } } } } }
      }
    },
    orderBy: { fullName: "asc" },
    take: 50
  });
  response.json({ patients });
});

app.get("/api/v1/patients/:patientId/invoices", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const clinicId = session.user.clinicId;
  if (!clinicId || !hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const canAccessAllPatients = hasClinicWidePatientAccess(session.user.userRoles);
  const doctorId = canAccessAllPatients ? null : getDoctorId(session.user);
  if (!canAccessAllPatients && !doctorId) {
    response.status(403).json({ error: "A valid doctor profile is required." });
    return;
  }
  const patient = canAccessAllPatients
    ? await prisma.patient.findFirst({
        where: { id: request.params.patientId, clinicId, ...notDeletedFilter() },
        select: { id: true, patientNumber: true, fullName: true, mobile: true }
      })
    : doctorId
      ? await findAssignedPatient(clinicId, doctorId, request.params.patientId)
      : null;
  if (!patient) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }

  const invoices = await prisma.invoice.findMany({
    where: {
      clinicId,
      patientId: patient.id,
      status: { notIn: ["DRAFT", "VOID"] },
      ...notDeletedFilter()
    },
    orderBy: { issuedAt: "desc" },
    include: {
      items: { select: { id: true, description: true, quantityHundredths: true, unitPriceMinor: true, lineTotalMinor: true } },
      payments: {
        where: { status: { in: ["SUCCEEDED", "REFUNDED", "PARTIALLY_REFUNDED"] } },
        include: { refunds: { where: { status: "SUCCEEDED" } } }
      }
    }
  });
  response.setHeader("Cache-Control", "no-store");
  response.json({
    invoices: invoices.map((invoice) => {
      const paidMinor = invoice.payments.reduce(
        (total, payment) => total + Math.max(
          0,
          payment.amountMinor - payment.refunds.reduce((sum, refund) => sum + refund.amountMinor, 0)
        ),
        0
      );
      return {
        id: invoice.id,
        invoiceNumber: invoice.invoiceNumber,
        status: invoice.status,
        currency: invoice.currency,
        totalMinor: invoice.totalMinor,
        remainingMinor: Math.max(0, invoice.totalMinor - paidMinor),
        issuedAt: invoice.issuedAt,
        dueAt: invoice.dueAt,
        items: invoice.items
      };
    })
  });
});

app.post("/api/v1/patients/:patientId/invoices", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const clinicId = session.user.clinicId;
  if (!clinicId || !hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }
  const parsed = invoiceCreateSchema.safeParse(request.body);
  if (!parsed.success || (parsed.data.dueAt && !isValidDateOnly(parsed.data.dueAt))) {
    response.status(400).json({ error: "Enter valid invoice items and a valid due date." });
    return;
  }

  const canAccessAllPatients = hasClinicWidePatientAccess(session.user.userRoles);
  const doctorId = canAccessAllPatients ? null : getDoctorId(session.user);
  if (!canAccessAllPatients && !doctorId) {
    response.status(403).json({ error: "A valid doctor profile is required." });
    return;
  }
  const patient = canAccessAllPatients
    ? await prisma.patient.findFirst({
        where: { id: request.params.patientId, clinicId, ...notDeletedFilter() },
        select: { id: true }
      })
    : doctorId
      ? await findAssignedPatient(clinicId, doctorId, request.params.patientId)
      : null;
  if (!patient) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }

  const totalMinor = parsed.data.items.reduce((total, item) => total + item.quantity * item.unitPriceMinor, 0);
  const invoice = await prisma.invoice.create({
    data: {
      clinicId,
      patientId: patient.id,
      createdById: session.userId,
      invoiceNumber: `INV-${Date.now()}-${randomBytes(3).toString("hex").toUpperCase()}`,
      status: "ISSUED",
      currency: "INR",
      subtotalMinor: totalMinor,
      totalMinor,
      issuedAt: new Date(),
      dueAt: parsed.data.dueAt ? new Date(`${parsed.data.dueAt}T23:59:59.999Z`) : null,
      items: {
        create: parsed.data.items.map((item) => ({
          clinicId,
          description: item.description,
          quantityHundredths: item.quantity * 100,
          unitPriceMinor: item.unitPriceMinor,
          lineTotalMinor: item.quantity * item.unitPriceMinor
        }))
      }
    },
    include: { items: true }
  });
  response.status(201).json({
    invoice: {
      id: invoice.id,
      invoiceNumber: invoice.invoiceNumber,
      status: invoice.status,
      currency: invoice.currency,
      totalMinor: invoice.totalMinor,
      remainingMinor: invoice.totalMinor,
      issuedAt: invoice.issuedAt,
      dueAt: invoice.dueAt,
      items: invoice.items
    }
  });
});

app.get("/api/v1/medications", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canViewMedications = session.user.userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "DOCTOR"].includes(role.code)
  );
  if (!session.user.clinicId || !canViewMedications) {
    response.status(403).json({ error: "Clinic administrator or doctor access is required." });
    return;
  }

  const medications = await prisma.medication.findMany({
    where: { clinicId: session.user.clinicId, isActive: true },
    select: { id: true, name: true, strength: true, form: true },
    orderBy: { name: "asc" },
    take: 500
  });
  response.setHeader("Cache-Control", "no-store");
  response.json({ medications });
});

app.post("/api/v1/medications", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canManageMedications = session.user.userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "DOCTOR"].includes(role.code)
  );
  if (!session.user.clinicId || !canManageMedications) {
    response.status(403).json({ error: "Clinic administrator or doctor access is required." });
    return;
  }

  const parsed = medicationSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a medicine name and valid strength or form." });
    return;
  }
  try {
    const medication = await prisma.medication.create({
      data: { clinicId: session.user.clinicId, ...parsed.data },
      select: { id: true, name: true, strength: true, form: true }
    });
    response.status(201).json({ medication });
  } catch (error) {
    if (isUniqueConstraintError(error)) {
      response.status(409).json({ error: "This medicine is already in the clinic catalog." });
      return;
    }
    throw error;
  }
});

app.get("/api/v1/appointments", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId || !hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const clinic = await prisma.clinic.findUnique({
    where: { id: session.user.clinicId },
    select: { timezone: true }
  });
  if (!clinic) {
    response.status(404).json({ error: "Clinic not found." });
    return;
  }
  const today = getLocalDateParts(new Date(), clinic.timezone).date;
  const date = typeof request.query.date === "string" ? request.query.date : today;
  if (!isValidDateOnly(date)) {
    response.status(400).json({ error: "Enter a valid appointment date." });
    return;
  }
  const dayStart = localDateTimeToUtc(date, "00:00", clinic.timezone);
  const nextDate = new Date(`${date}T12:00:00.000Z`);
  nextDate.setUTCDate(nextDate.getUTCDate() + 1);
  const dayEnd = localDateTimeToUtc(nextDate.toISOString().slice(0, 10), "00:00", clinic.timezone);
  const doctorId = getDoctorId(session.user);
  const appointments = await prisma.appointment.findMany({
    where: {
      clinicId: session.user.clinicId,
      ...(doctorId ? { doctorId } : {}),
      startsAt: { gte: dayStart, lt: dayEnd }
    },
    orderBy: { startsAt: "asc" },
    take: 200,
    include: {
      patient: { select: { id: true, patientNumber: true, fullName: true, mobile: true } },
      doctor: { include: { user: { select: { fullName: true } } } },
      queueTokens: { take: 1, orderBy: { createdAt: "desc" } }
    }
  });
  response.setHeader("Cache-Control", "no-store");
  response.json({ appointments, timezone: clinic.timezone });
});

app.patch("/api/v1/appointments/:appointmentId/status", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const canManageAppointments = session.user.userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "DOCTOR", "RECEPTIONIST"].includes(role.code)
  );
  if (!session.user.clinicId || !canManageAppointments) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const parsed = appointmentStatusSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Choose a valid appointment status." });
    return;
  }
  const isClinicAdmin = session.user.userRoles.some(({ role }) => role.code === "CLINIC_ADMIN");
  const doctorId = isClinicAdmin ? null : getDoctorId(session.user);
  const appointment = await prisma.appointment.findFirst({
    where: {
      id: request.params.appointmentId,
      clinicId: session.user.clinicId,
      ...(doctorId ? { doctorId } : {})
    },
    select: { id: true, patientId: true, doctorId: true }
  });
  if (!appointment) {
    response.status(404).json({ error: "Appointment not found in your clinic schedule." });
    return;
  }

  try {
    const updated = await prisma.$transaction(async (transaction) => {
      const result = await transaction.appointment.updateMany({
        where: { id: appointment.id, clinicId: session.user.clinicId!, status: "PENDING" },
        data: {
          status: parsed.data.status,
          ...(parsed.data.status === "CANCELLED" ? { cancelledAt: new Date() } : {})
        }
      });
      if (result.count !== 1) {
        throw new AppointmentStatusConflictError();
      }
      if (parsed.data.status === "CONFIRMED") {
        await transaction.patientDoctorAssignment.updateMany({
          where: {
            clinicId: session.user.clinicId!,
            patientId: appointment.patientId,
            isCurrent: true,
            doctorId: { not: appointment.doctorId }
          },
          data: { isCurrent: false, endedAt: new Date() }
        });
        const currentAssignment = await transaction.patientDoctorAssignment.findFirst({
          where: {
            clinicId: session.user.clinicId!,
            patientId: appointment.patientId,
            doctorId: appointment.doctorId,
            isCurrent: true
          },
          select: { id: true }
        });
        if (!currentAssignment) {
          await transaction.patientDoctorAssignment.create({
            data: {
              clinicId: session.user.clinicId!,
              patientId: appointment.patientId,
              doctorId: appointment.doctorId,
              assignedById: session.user.id,
              reason: "Appointment confirmed"
            }
          });
        }
      } else {
        await transaction.appointmentSlotClaim.deleteMany({
          where: { clinicId: session.user.clinicId!, appointmentId: appointment.id }
        });
      }
      return transaction.appointment.findUnique({
        where: { id: appointment.id },
        select: { id: true, status: true, startsAt: true, endsAt: true }
      });
    });
    response.json({ appointment: updated });
  } catch (error) {
    if (error instanceof AppointmentStatusConflictError || isTransactionConflict(error)) {
      response.status(409).json({ error: "This appointment was already updated." });
      return;
    }
    throw error;
  }
});

app.post("/api/v1/appointments/:appointmentId/check-in", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId || !hasClinicStaffRole(session.user.userRoles)) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const appointment = await prisma.appointment.findFirst({
    where: { id: request.params.appointmentId, clinicId: session.user.clinicId },
    include: { queueTokens: { take: 1 } }
  });
  if (!appointment) {
    response.status(404).json({ error: "Appointment not found in this clinic." });
    return;
  }
  const actorDoctorId = getDoctorId(session.user);
  if (actorDoctorId && actorDoctorId !== appointment.doctorId) {
    response.status(403).json({ error: "Doctors can check in only their own appointments." });
    return;
  }
  if (appointment.queueTokens[0]) {
    response.json({ token: appointment.queueTokens[0] });
    return;
  }
  if (!["PENDING", "CONFIRMED"].includes(appointment.status)) {
    response.status(409).json({ error: "This appointment cannot be checked in." });
    return;
  }

  const clinic = await prisma.clinic.findUnique({
    where: { id: session.user.clinicId },
    select: { timezone: true }
  });
  if (!clinic) {
    response.status(404).json({ error: "Clinic not found." });
    return;
  }
  const localDate = getLocalDateParts(new Date(), clinic.timezone).date;
  const queueDate = new Date(`${localDate}T00:00:00.000Z`);

  try {
    const token = await prisma.$transaction(async (transaction) => {
      const currentAppointment = await transaction.appointment.updateMany({
        where: {
          id: appointment.id,
          clinicId: session.user.clinicId!,
          status: { in: ["PENDING", "CONFIRMED"] }
        },
        data: { status: "CHECKED_IN" }
      });
      if (currentAppointment.count !== 1) {
        throw new BookingConflictError();
      }

      const counter = await transaction.queueTokenCounter.upsert({
        where: {
          clinicId_doctorId_queueDate: {
            clinicId: session.user.clinicId!,
            doctorId: appointment.doctorId,
            queueDate
          }
        },
        update: { currentNumber: { increment: 1 } },
        create: {
          clinicId: session.user.clinicId!,
          doctorId: appointment.doctorId,
          queueDate,
          currentNumber: 1
        }
      });
      return transaction.queueToken.create({
        data: {
          clinicId: session.user.clinicId!,
          patientId: appointment.patientId,
          doctorId: appointment.doctorId,
          appointmentId: appointment.id,
          tokenNumber: counter.currentNumber,
          queueDate,
          status: "CHECKED_IN",
          checkedInAt: new Date()
        }
      });
    });
    response.status(201).json({ token });
  } catch (error) {
    if (error instanceof BookingConflictError || isUniqueConstraintError(error) || isTransactionConflict(error)) {
      response.status(409).json({ error: "This appointment has already been checked in." });
      return;
    }
    throw error;
  }
});

app.post("/api/v1/patients", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  if (!session.user.clinicId) {
    response.status(403).json({ error: "Clinic access is required." });
    return;
  }

  const roleCodes = session.user.userRoles.map(({ role }) => role.code);
  const isDoctor = roleCodes.includes("DOCTOR");
  if (!isDoctor && !roleCodes.some((code) => ["CLINIC_ADMIN", "RECEPTIONIST"].includes(code))) {
    response.status(403).json({ error: "Clinic staff access is required." });
    return;
  }

  const parsed = patientSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Enter a valid patient name and mobile number." });
    return;
  }

  let doctorId: string | undefined;
  if (isDoctor) {
    doctorId = session.user.doctor?.id;
    if (!doctorId) {
      response.status(403).json({ error: "Doctor profile is not configured." });
      return;
    }
  } else {
    doctorId = parsed.data.doctorId;
    if (!doctorId) {
      response.status(400).json({ error: "Choose the doctor responsible for this patient." });
      return;
    }
  }

  const doctor = await prisma.doctor.findFirst({
    where: {
      id: doctorId,
      clinicId: session.user.clinicId,
      ...notDeletedFilter(),
      user: { is: { status: "ACTIVE", ...notDeletedFilter() } }
    },
    select: { id: true }
  });
  if (!doctor) {
    response.status(400).json({ error: "The selected doctor is not active in this clinic." });
    return;
  }

  const patientNumber = `P-${randomBytes(6).toString("hex").toUpperCase()}`;
  const patient = await prisma.$transaction(async (transaction) => {
    const newPatient = await transaction.patient.create({
      data: {
        clinicId: session.user.clinicId!,
        patientNumber,
        fullName: parsed.data.fullName,
        mobile: parsed.data.mobile,
        whatsapp: parsed.data.whatsapp,
        email: parsed.data.email,
        dateOfBirth: parsed.data.dateOfBirth ? new Date(`${parsed.data.dateOfBirth}T00:00:00.000Z`) : undefined,
        gender: parsed.data.gender
      }
    });

    await transaction.patientDoctorAssignment.create({
      data: {
        clinicId: session.user.clinicId!,
        patientId: newPatient.id,
        doctorId,
        assignedById: session.user.id
      }
    });
    return newPatient;
  });

  response.status(201).json({
    patient: {
      id: patient.id,
      patientNumber: patient.patientNumber,
      fullName: patient.fullName,
      mobile: patient.mobile
    }
  });
});

app.get("/api/v1/patients/:patientId/dental-chart", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const doctorId = getDoctorId(session.user);
  if (!doctorId || !session.user.clinicId) {
    response.status(403).json({ error: "A clinic doctor account is required." });
    return;
  }

  const patient = await findAssignedPatient(session.user.clinicId, doctorId, request.params.patientId);
  if (!patient) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }

  const chart = await prisma.dentalChart.findUnique({
    where: { patientId: patient.id },
    include: {
      toothConditions: {
        orderBy: [{ recordedAt: "desc" }, { createdAt: "desc" }],
        include: { recordedBy: { select: { fullName: true } } }
      }
    }
  });
  response.json({
    patient: { id: patient.id, patientNumber: patient.patientNumber, fullName: patient.fullName },
    chart
  });
});

app.get("/api/v1/patients/:patientId/prescriptions", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const doctorId = getDoctorId(session.user);
  if (!doctorId || !session.user.clinicId) {
    response.status(403).json({ error: "A clinic doctor account is required." });
    return;
  }
  const patient = await findAssignedPatient(session.user.clinicId, doctorId, request.params.patientId);
  if (!patient) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }
  const prescriptions = await prisma.prescription.findMany({
    where: { clinicId: session.user.clinicId, patientId: patient.id },
    orderBy: { issuedAt: "desc" },
    take: 50,
    include: {
      patient: {
        select: {
          id: true,
          patientNumber: true,
          fullName: true,
          mobile: true,
          dateOfBirth: true,
          gender: true
        }
      },
      clinic: {
        select: {
          name: true,
          brandName: true,
          logoUrl: true,
          phone: true,
          email: true,
          address: true
        }
      },
      items: true,
      doctor: {
        select: {
          specialization: true,
          registrationNumber: true,
          prescriptionAccentColor: true,
          prescriptionFooter: true,
          user: { select: { fullName: true, phone: true } }
        }
      }
    }
  });
  response.setHeader("Cache-Control", "no-store");
  response.json({ patient, prescriptions });
});

app.post("/api/v1/patients/:patientId/prescriptions", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const doctorId = getDoctorId(session.user);
  if (!doctorId || !session.user.clinicId) {
    response.status(403).json({ error: "A clinic doctor account is required." });
    return;
  }
  const parsed = prescriptionSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Add at least one valid medication to the prescription." });
    return;
  }
  const patient = await findAssignedPatient(session.user.clinicId, doctorId, request.params.patientId);
  if (!patient) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }

  const medicationIds = [...new Set(parsed.data.items.flatMap((item) => item.medicationId ? [item.medicationId] : []))];
  const catalogMedications = medicationIds.length
    ? await prisma.medication.findMany({
        where: { clinicId: session.user.clinicId, id: { in: medicationIds }, isActive: true },
        select: { id: true, name: true, strength: true, form: true }
      })
    : [];
  if (catalogMedications.length !== medicationIds.length) {
    response.status(400).json({ error: "A selected catalog medicine is no longer available." });
    return;
  }
  const medicationsById = new Map(catalogMedications.map((medication) => [medication.id, medication]));
  const prescription = await prisma.prescription.create({
    data: {
      clinicId: session.user.clinicId,
      patientId: patient.id,
      doctorId,
      authoredById: session.user.id,
      notes: parsed.data.notes || null,
      items: {
        create: parsed.data.items.map((item) => {
          const medication = item.medicationId ? medicationsById.get(item.medicationId) : undefined;
          return {
            clinicId: session.user.clinicId!,
            medicationId: medication?.id ?? null,
            medicationName: medication
              ? [medication.name, medication.strength, medication.form].filter(Boolean).join(" ")
              : item.medicationName,
            dosage: item.dosage || null,
            frequency: item.frequency || null,
            duration: item.duration || null,
            instructions: item.instructions || null
          };
        })
      }
    },
    include: {
      patient: {
        select: {
          id: true,
          patientNumber: true,
          fullName: true,
          mobile: true,
          dateOfBirth: true,
          gender: true
        }
      },
      clinic: {
        select: {
          name: true,
          brandName: true,
          logoUrl: true,
          phone: true,
          email: true,
          address: true
        }
      },
      doctor: {
        select: {
          specialization: true,
          registrationNumber: true,
          prescriptionAccentColor: true,
          prescriptionFooter: true,
          user: { select: { fullName: true, phone: true } }
        }
      },
      items: true
    }
  });
  response.status(201).json({ prescription });
});

app.post("/api/v1/patients/:patientId/dental-chart/conditions", async (request, response) => {
  const session = await getValidSession(request, response);
  if (!session) {
    response.status(401).json({ error: "Authentication required." });
    return;
  }
  const doctorId = getDoctorId(session.user);
  if (!doctorId || !session.user.clinicId) {
    response.status(403).json({ error: "A clinic doctor account is required." });
    return;
  }

  const parsed = toothConditionSchema.safeParse(request.body);
  if (!parsed.success) {
    response.status(400).json({ error: "Choose a valid FDI tooth number and condition." });
    return;
  }

  const condition = await prisma.$transaction(async (transaction) => {
    const patient = await transaction.patient.findFirst({
      where: {
        id: request.params.patientId,
        clinicId: session.user.clinicId!,
        ...notDeletedFilter(),
        assignments: { some: { doctorId, isCurrent: true } }
      },
      select: { id: true }
    });
    if (!patient) {
      return null;
    }

    const chart = await transaction.dentalChart.upsert({
      where: { patientId: patient.id },
      update: {},
      create: { clinicId: session.user.clinicId!, patientId: patient.id }
    });

    return transaction.toothCondition.create({
      data: {
        clinicId: session.user.clinicId!,
        chartId: chart.id,
        recordedById: session.user.id,
        toothNumber: parsed.data.toothNumber,
        condition: parsed.data.condition,
        surface: parsed.data.surface,
        notes: parsed.data.notes
      },
      include: { recordedBy: { select: { fullName: true } } }
    });
  });

  if (!condition) {
    response.status(404).json({ error: "Patient not found or not assigned to this doctor." });
    return;
  }
  response.status(201).json({ condition });
});

app.use((_request, response) => {
  response.status(404).json({ error: "Endpoint not found." });
});

app.use((error: unknown, _request: Request, response: Response, _next: NextFunction) => {
  console.error("API request failed:", error instanceof Error ? error.name : "Unknown error");
  response.status(500).json({ error: "An unexpected server error occurred." });
});

app.listen(port, () => {
  console.log(`Dental Practice OS API listening on port ${port}`);
  void prisma.$runCommandRaw({ ping: 1 })
    .then(() => console.log("MongoDB connected successfully."))
    .catch((error: unknown) => {
      const code =
        error !== null && typeof error === "object" && "code" in error && typeof error.code === "string"
          ? ` (${error.code})`
          : "";
      const details = error instanceof Error ? error.message : "Unknown error";
      console.error(`MongoDB connection failed${code}: ${details}`);
    });
});

function readSessionToken(request: Request): string | undefined {
  const cookies = request.headers.cookie?.split(";") ?? [];
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator >= 0 && cookie.slice(0, separator).trim() === sessionCookieName) {
      return cookie.slice(separator + 1).trim() || undefined;
    }
  }
  return undefined;
}

async function getValidSession(request: Request, response: Response) {
  const token = readSessionToken(request);
  if (!token) {
    return null;
  }

  const session = await prisma.authSession.findUnique({
    where: { tokenHash: hashToken(token) },
    include: {
      user: {
        include: {
          clinic: true,
          doctor: true,
          userRoles: { include: { role: true } }
        }
      }
    }
  });

  if (
    !session ||
    session.revokedAt ||
    session.expiresAt <= new Date() ||
    session.user.status !== "ACTIVE" ||
    session.user.deletedAt
  ) {
    clearSessionCookie(response);
    return null;
  }
  return session;
}

function readPatientSessionToken(request: Request): string | undefined {
  const cookies = request.headers.cookie?.split(";") ?? [];
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator >= 0 && cookie.slice(0, separator).trim() === patientSessionCookieName) {
      return cookie.slice(separator + 1).trim() || undefined;
    }
  }
  return undefined;
}

async function getValidPatientPortalSession(request: Request, response: Response) {
  const token = readPatientSessionToken(request);
  if (!token) {
    return null;
  }

  const session = await prisma.patientPortalSession.findUnique({
    where: { tokenHash: hashToken(token) },
    include: { clinic: true }
  });
  if (!session || session.revokedAt || session.expiresAt <= new Date() || !session.clinic.isActive) {
    clearPatientSessionCookie(response);
    return null;
  }
  return session;
}

async function getPublicClinic() {
  const slug = process.env.PUBLIC_CLINIC_SLUG?.trim() || process.env.INITIAL_CLINIC_SLUG?.trim();
  if (!slug) {
    return null;
  }
  return prisma.clinic.findFirst({ where: { slug, isActive: true } });
}

function getDoctorId(user: { clinicId: string | null; doctor: { id: string } | null; userRoles: { role: { code: string } }[] }): string | null {
  if (!user.clinicId || !user.userRoles.some(({ role }) => role.code === "DOCTOR")) {
    return null;
  }
  return user.doctor?.id ?? null;
}

function hasClinicStaffRole(userRoles: { role: { code: string } }[]): boolean {
  return userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "DOCTOR", "RECEPTIONIST"].includes(role.code)
  );
}

function hasClinicWidePatientAccess(userRoles: { role: { code: string } }[]): boolean {
  return userRoles.some(({ role }) =>
    ["CLINIC_ADMIN", "RECEPTIONIST"].includes(role.code)
  );
}

function isValidDateOnly(value: string): boolean {
  const date = new Date(`${value}T00:00:00.000Z`);
  return !Number.isNaN(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function addDateDays(value: string, days: number): string {
  const date = new Date(`${value}T12:00:00.000Z`);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function findAssignedPatient(clinicId: string, doctorId: string, patientId: string) {
  return prisma.patient.findFirst({
    where: {
      id: patientId,
      clinicId,
      AND: [notDeletedFilter(), {
        OR: [
        { assignments: { some: { clinicId, doctorId, isCurrent: true } } },
        {
          appointments: {
            some: {
              clinicId,
              doctorId,
              status: { in: ["CONFIRMED", "CHECKED_IN", "IN_CONSULTATION", "COMPLETED"] }
            }
          }
        }
        ]
      }]
    },
    select: {
      id: true,
      patientNumber: true,
      fullName: true,
      mobile: true,
      dateOfBirth: true,
      gender: true
    }
  });
}

function isHttpsUrl(value: string): boolean {
  try {
    return new URL(value).protocol === "https:";
  } catch {
    return false;
  }
}

function isValidTimeZone(value: string): boolean {
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

// function setSessionCookie(response: Response, token: string): void {
//   const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
//   response.append(
//     "Set-Cookie",
//     `${sessionCookieName}=${token}; HttpOnly; SameSite=Strict; Path=/api/v1; Max-Age=${sessionLifetimeDays * 24 * 60 * 60}${secure}`
//   );
// }

// function clearSessionCookie(response: Response): void {
//   const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
//   response.append(
//     "Set-Cookie",
//     `${sessionCookieName}=; HttpOnly; SameSite=Strict; Path=/api/v1; Max-Age=0${secure}`
//   );
// }

// function setPatientSessionCookie(response: Response, token: string): void {
//   const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
//   response.append(
//     "Set-Cookie",
//     `${patientSessionCookieName}=${token}; HttpOnly; SameSite=Strict; Path=/api/v1/patient; Max-Age=${patientSessionLifetimeDays * 24 * 60 * 60}${secure}`
//   );
// }

// function clearPatientSessionCookie(response: Response): void {
//   const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
//   response.append(
//     "Set-Cookie",
//     `${patientSessionCookieName}=; HttpOnly; SameSite=Strict; Path=/api/v1/patient; Max-Age=0${secure}`
//   );
// }
function cookieAttributes(path: string, maxAgeSeconds: number): string {
  const isProd = process.env.NODE_ENV === "production";
  const sameSite = isProd ? "SameSite=None; Secure" : "SameSite=Lax";
  return `HttpOnly; ${sameSite}; Path=${path}; Max-Age=${maxAgeSeconds}`;
}

function setSessionCookie(response: Response, token: string): void {
  response.append(
    "Set-Cookie",
    `${sessionCookieName}=${token}; ${cookieAttributes("/api/v1", sessionLifetimeDays * 24 * 60 * 60)}`
  );
}

function clearSessionCookie(response: Response): void {
  response.append(
    "Set-Cookie",
    `${sessionCookieName}=; ${cookieAttributes("/api/v1", 0)}`
  );
}

function setPatientSessionCookie(response: Response, token: string): void {
  response.append(
    "Set-Cookie",
    `${patientSessionCookieName}=${token}; ${cookieAttributes("/api/v1/patient", patientSessionLifetimeDays * 24 * 60 * 60)}`
  );
}

function clearPatientSessionCookie(response: Response): void {
  response.append(
    "Set-Cookie",
    `${patientSessionCookieName}=; ${cookieAttributes("/api/v1/patient", 0)}`
  );
}
class BookingConflictError extends Error {}

class AmbiguousPatientMatchError extends Error {}

class AppointmentStatusConflictError extends Error {}

class PaymentInProgressError extends Error {}

class CashInvoiceUnavailableError extends Error {}

function isUniqueConstraintError(error: unknown): boolean {
  return typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "P2002";
}

function notDeletedFilter() {
  return { OR: [{ deletedAt: null }, { deletedAt: { isSet: false } }] };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isTransactionConflict(error: unknown): boolean {
  return typeof error === "object" &&
    error !== null &&
    "code" in error &&
    error.code === "P2034";
}

function serializeUser(user: {
  id: string;
  fullName: string;
  email: string;
  phone: string | null;
  clinic: { id: string; name: string; slug: string } | null;
  doctor?: { id: string } | null;
  userRoles: { role: { code: string; name: string } }[];
}) {
  return {
    id: user.id,
    fullName: user.fullName,
    email: user.email,
    phone: user.phone,
    doctorId: user.doctor?.id ?? null,
    clinic: user.clinic ? { id: user.clinic.id, name: user.clinic.name, slug: user.clinic.slug } : null,
    roles: user.userRoles.map(({ role }) => ({ code: role.code, name: role.name }))
  };
}
