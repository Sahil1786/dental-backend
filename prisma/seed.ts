import "dotenv/config";
import { z } from "zod";
import { hashPassword } from "../src/auth.js";
import { PrismaClient } from "@prisma/dental-client-clinic";

const prisma = new PrismaClient();

const configSchema = z.object({
  clinicName: z.string().trim().min(1),
  clinicSlug: z.string().trim().regex(/^[a-z0-9]+(?:-[a-z0-9]+)*$/),
  adminName: z.string().trim().min(2),
  adminEmail: z.string().trim().email().transform((email) => email.toLowerCase()),
  adminPassword: z.string().min(12).max(256)
});

const roleDefinitions = [
  { code: "CLINIC_ADMIN", name: "Clinic Administrator" },
  { code: "DOCTOR", name: "Doctor" },
  { code: "RECEPTIONIST", name: "Receptionist" }
] as const;

async function main(): Promise<void> {
  const parsed = configSchema.safeParse({
    clinicName: process.env.INITIAL_CLINIC_NAME,
    clinicSlug: process.env.INITIAL_CLINIC_SLUG,
    adminName: process.env.INITIAL_ADMIN_NAME,
    adminEmail: process.env.INITIAL_ADMIN_EMAIL,
    adminPassword: process.env.INITIAL_ADMIN_PASSWORD
  });

  if (!parsed.success) {
    throw new Error(
      "Configure INITIAL_CLINIC_NAME, INITIAL_CLINIC_SLUG, INITIAL_ADMIN_NAME, INITIAL_ADMIN_EMAIL, and an INITIAL_ADMIN_PASSWORD of at least 12 characters."
    );
  }

  const { clinicName, clinicSlug, adminName, adminEmail, adminPassword } = parsed.data;
  const clinic = await prisma.clinic.upsert({
    where: { slug: clinicSlug },
    update: { name: clinicName },
    create: { name: clinicName, slug: clinicSlug }
  });

  const roles = new Map<string, { id: string }>();
  for (const definition of roleDefinitions) {
    const role = await prisma.role.upsert({
      where: { clinicId_code: { clinicId: clinic.id, code: definition.code } },
      update: { name: definition.name, isSystem: true },
      create: {
        clinicId: clinic.id,
        code: definition.code,
        name: definition.name,
        isSystem: true
      }
    });
    roles.set(definition.code, role);
  }

  const staffManagementPermission = await prisma.permission.upsert({
    where: { key: "staff.manage" },
    update: { description: "Invite and manage clinic staff." },
    create: { key: "staff.manage", description: "Invite and manage clinic staff." }
  });
  const clinicAdminRole = roles.get("CLINIC_ADMIN");
  if (!clinicAdminRole) {
    throw new Error("Clinic administrator role could not be initialized.");
  }

  await prisma.rolePermission.upsert({
    where: {
      roleId_permissionId: {
        roleId: clinicAdminRole.id,
        permissionId: staffManagementPermission.id
      }
    },
    update: {},
    create: { roleId: clinicAdminRole.id, permissionId: staffManagementPermission.id }
  });

  const passwordHash = await hashPassword(adminPassword);
  const admin = await prisma.user.upsert({
    where: { clinicId_email: { clinicId: clinic.id, email: adminEmail } },
    update: { fullName: adminName },
    create: {
      clinicId: clinic.id,
      email: adminEmail,
      fullName: adminName,
      passwordHash,
      status: "ACTIVE"
    }
  });

  await prisma.userRole.upsert({
    where: {
      clinicId_userId_roleId: {
        clinicId: clinic.id,
        userId: admin.id,
        roleId: clinicAdminRole.id
      }
    },
    update: {},
    create: {
      clinicId: clinic.id,
      userId: admin.id,
      roleId: clinicAdminRole.id
    }
  });

  console.log(`Configured clinic "${clinic.name}" and its administrator account.`);
}

main()
  .catch((error: unknown) => {
    if (error instanceof Error && error.message.startsWith("Configure INITIAL_")) {
      console.error(error.message);
    } else {
      console.error("Clinic bootstrap failed:", error instanceof Error ? error.name : "Unknown error");
    }
    process.exitCode = 1;
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
