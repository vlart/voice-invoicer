-- Support owner-scoped UUID keyset pagination.
CREATE INDEX "Invoice_ownerId_id_idx" ON "Invoice"("ownerId", "id");
