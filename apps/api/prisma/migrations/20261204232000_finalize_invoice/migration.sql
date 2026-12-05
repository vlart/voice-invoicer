-- AlterTable
ALTER TABLE "Invoice" ADD COLUMN     "finalizedAt" TIMESTAMPTZ(3),
ADD COLUMN     "number" VARCHAR(32);

-- AlterTable
ALTER TABLE "User" ADD COLUMN     "invoiceSequence" BIGINT NOT NULL DEFAULT 0;

-- CreateIndex
CREATE UNIQUE INDEX "Invoice_ownerId_number_key" ON "Invoice"("ownerId", "number");

-- Drafts have neither field; finalized invoices must have both.
ALTER TABLE "Invoice" ADD CONSTRAINT "Invoice_finalization_pair" CHECK (
    ("number" IS NULL AND "finalizedAt" IS NULL)
    OR ("number" IS NOT NULL AND "finalizedAt" IS NOT NULL AND "number" ~ '^INV-[0-9]{6,19}$')
);
ALTER TABLE "User" ADD CONSTRAINT "User_invoiceSequence_nonnegative" CHECK ("invoiceSequence" >= 0);
