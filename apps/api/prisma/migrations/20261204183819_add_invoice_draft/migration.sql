-- CreateEnum
CREATE TYPE "Currency" AS ENUM ('MDL', 'EUR', 'USD');

-- CreateEnum
CREATE TYPE "InvoiceStatus" AS ENUM ('draft', 'sent', 'paid');

-- CreateTable
CREATE TABLE "Invoice" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "ownerId" UUID NOT NULL,
    "customerId" UUID NOT NULL,
    "currency" "Currency" NOT NULL,
    "status" "InvoiceStatus" NOT NULL DEFAULT 'draft',
    "totalMinor" BIGINT NOT NULL,
    "createdAt" TIMESTAMPTZ(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Invoice_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "InvoiceLine" (
    "id" UUID NOT NULL DEFAULT gen_random_uuid(),
    "invoiceId" UUID NOT NULL,
    "description" VARCHAR(500) NOT NULL,
    "quantity" INTEGER NOT NULL,
    "unitPriceMinor" BIGINT NOT NULL,
    "lineTotalMinor" BIGINT NOT NULL,
    "position" INTEGER NOT NULL,

    CONSTRAINT "InvoiceLine_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "InvoiceLine_invoiceId_position_key" ON "InvoiceLine"("invoiceId", "position");

-- CreateIndex
CREATE UNIQUE INDEX "Customer_id_ownerId_key" ON "Customer"("id", "ownerId");

-- AddForeignKey
ALTER TABLE "Invoice" ADD CONSTRAINT "Invoice_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Invoice" ADD CONSTRAINT "Invoice_customerId_ownerId_fkey" FOREIGN KEY ("customerId", "ownerId") REFERENCES "Customer"("id", "ownerId") ON DELETE RESTRICT ON UPDATE RESTRICT;

-- AddForeignKey
ALTER TABLE "InvoiceLine" ADD CONSTRAINT "InvoiceLine_invoiceId_fkey" FOREIGN KEY ("invoiceId") REFERENCES "Invoice"("id") ON DELETE CASCADE ON UPDATE CASCADE;


-- Financial invariants apply to direct writes as well as the API.
ALTER TABLE "Invoice" ADD CONSTRAINT "Invoice_totalMinor_nonnegative" CHECK ("totalMinor" >= 0);
ALTER TABLE "InvoiceLine" ADD CONSTRAINT "InvoiceLine_valid_values" CHECK (
    "quantity" BETWEEN 1 AND 1000000
    AND "position" BETWEEN 0 AND 99
    AND length(btrim("description")) > 0
    AND "unitPriceMinor" >= 0
    AND "lineTotalMinor" >= 0
    AND "lineTotalMinor"::numeric = "unitPriceMinor"::numeric * "quantity"
);
