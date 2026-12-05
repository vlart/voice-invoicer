import type { FastifyInstance } from 'fastify';
import type { createDatabase } from '../database.js';
import { protectWithSession } from '../auth/session.js';
import { Currency, InvoiceStatus } from '../generated/prisma/client.js';
import type { Prisma } from '../generated/prisma/client.js';

const maxMoneyMinor = 9223372036854775807n;
const moneySchema = {
  type: 'string', maxLength: 19,
  pattern: '^(0|[1-9][0-9]*)$',
  // Exclude all non-digits, including the final newline allowed by a regex $ anchor.
  not: { pattern: '[^0-9]' },
};
const invoiceSummarySelect = {
  id: true, customerId: true, currency: true, status: true, totalMinor: true, createdAt: true, number: true, finalizedAt: true,
} as const;
const invoiceSelect = {
  ...invoiceSummarySelect,
  lines: {
    orderBy: { position: 'asc' },
    select: { id: true, position: true, description: true, quantity: true, unitPriceMinor: true, lineTotalMinor: true },
  },
} as const;

type PublicInvoice = Prisma.InvoiceGetPayload<{ select: typeof invoiceSelect }>;

function serializeInvoiceSummary(invoice: Prisma.InvoiceGetPayload<{ select: typeof invoiceSummarySelect }>) {
  return {
    id: invoice.id, customerId: invoice.customerId, currency: invoice.currency, status: invoice.status,
    totalMinor: invoice.totalMinor.toString(), createdAt: invoice.createdAt,
    number: invoice.number, finalizedAt: invoice.finalizedAt,
  };
}

function serializeInvoice(invoice: PublicInvoice) {
  return { invoice: {
    ...serializeInvoiceSummary(invoice),
    lines: invoice.lines.map(line => ({
      id: line.id, position: line.position, description: line.description, quantity: line.quantity,
      unitPriceMinor: line.unitPriceMinor.toString(), lineTotalMinor: line.lineTotalMinor.toString(),
    })),
  } };
}

const invoiceSummarySchema = {
  type: 'object', additionalProperties: false,
  required: ['id', 'customerId', 'currency', 'status', 'totalMinor', 'createdAt', 'number', 'finalizedAt'],
  properties: {
    id: { type: 'string', format: 'uuid' }, customerId: { type: 'string', format: 'uuid' },
    currency: { type: 'string', enum: Object.values(Currency) }, status: { type: 'string', enum: Object.values(InvoiceStatus) },
    number: { anyOf: [{ type: 'string' }, { type: 'null' }] },
    finalizedAt: { anyOf: [{ type: 'string', format: 'date-time' }, { type: 'null' }] },
    totalMinor: moneySchema, createdAt: { type: 'string', format: 'date-time' },
  },
};

const invoiceResponseSchema = {
  type: 'object', additionalProperties: false, required: ['invoice'],
  properties: {
    invoice: {
      ...invoiceSummarySchema,
      required: [...invoiceSummarySchema.required, 'lines'],
      properties: {
        ...invoiceSummarySchema.properties,
        lines: {
          type: 'array', items: {
            type: 'object', additionalProperties: false,
            required: ['id', 'position', 'description', 'quantity', 'unitPriceMinor', 'lineTotalMinor'],
            properties: {
              id: { type: 'string', format: 'uuid' }, position: { type: 'integer' },
              description: { type: 'string' }, quantity: { type: 'integer' },
              unitPriceMinor: moneySchema, lineTotalMinor: moneySchema,
            },
          },
        },
      },
    },
  },
};

const draftBodySchema = {
  type: 'object', additionalProperties: false, required: ['customerId', 'currency', 'lines'],
  properties: {
    customerId: { type: 'string', format: 'uuid' },
    currency: { type: 'string', enum: Object.values(Currency) },
    lines: {
      type: 'array', minItems: 1, maxItems: 100,
      items: {
        type: 'object', additionalProperties: false, required: ['description', 'quantity', 'unitPriceMinor'],
        properties: {
          description: { type: 'string', minLength: 1, maxLength: 500 },
          quantity: { type: 'integer', minimum: 1, maximum: 1000000 },
          unitPriceMinor: moneySchema,
        },
      },
    },
  },
};

type DraftInput = {
  customerId: string;
  currency: Currency;
  lines: { description: string; quantity: number; unitPriceMinor: string }[];
};
class CustomerUnavailable extends Error {}
class InvoiceUnavailable extends Error {}
class InvoiceNotEditable extends Error {}
class InvoiceAlreadyFinalized extends Error {}
class InvoiceNotFinalizable extends Error {}
class InvoiceAlreadySent extends Error {}
class InvoiceNotSendable extends Error {}
class InvoiceNotPayable extends Error {}

async function lockInvoice(tx: Prisma.TransactionClient, id: string, ownerId: string) {
  const [invoice] = await tx.$queryRaw<{ id: string; status: string; finalizedAt: Date | null }[]>`
    SELECT "id", "status", "finalizedAt" FROM "Invoice"
    WHERE "id" = ${id}::uuid AND "ownerId" = ${ownerId}::uuid
    FOR UPDATE`;
  if (!invoice) throw new InvoiceUnavailable();
  return invoice;
}

function trimDescriptions(body: DraftInput | undefined) {
  if (Array.isArray(body?.lines)) {
    for (const line of body.lines) {
      if (line && typeof line.description === 'string') line.description = line.description.trim();
    }
  }
}

function calculateDraft(body: DraftInput) {
  const lines = body.lines.map((line, position) => {
    const unitPriceMinor = BigInt(line.unitPriceMinor);
    return {
      description: line.description, quantity: line.quantity, unitPriceMinor, position,
      lineTotalMinor: unitPriceMinor * BigInt(line.quantity),
    };
  });
  const totalMinor = lines.reduce((sum, line) => sum + line.lineTotalMinor, 0n);
  if (totalMinor > maxMoneyMinor || lines.some(line => line.unitPriceMinor > maxMoneyMinor || line.lineTotalMinor > maxMoneyMinor)) return null;
  return { lines, totalMinor };
}

export async function registerInvoiceRoutes(app: FastifyInstance, database: ReturnType<typeof createDatabase>) {
  protectWithSession(app, database);
  app.get<{ Querystring: { limit?: string; cursor?: string } }>('/api/v1/invoices', {
    schema: {
      querystring: {
        type: 'object', additionalProperties: false,
        properties: {
          limit: { type: 'string', maxLength: 3, pattern: '^(100|[1-9][0-9]?)$', not: { pattern: '[^0-9]' } },
          cursor: { type: 'string', format: 'uuid' },
        },
      },
      response: {
        200: {
          type: 'object', additionalProperties: false, required: ['invoices', 'nextCursor'],
          properties: {
            invoices: { type: 'array', maxItems: 100, items: invoiceSummarySchema },
            nextCursor: { type: ['string', 'null'], format: 'uuid' },
          },
        },
      },
    },
  }, async request => {
    const limit = Number(request.query.limit ?? '20');
    const rows = await database.invoice.findMany({
      where: {
        ownerId: request.authenticatedUserId!,
        ...(request.query.cursor ? { id: { gt: request.query.cursor } } : {}),
      },
      orderBy: { id: 'asc' },
      take: limit + 1,
      select: invoiceSummarySelect,
    });
    const invoices = rows.slice(0, limit);
    return {
      invoices: invoices.map(serializeInvoiceSummary),
      nextCursor: rows.length > limit ? invoices[invoices.length - 1]!.id : null,
    };
  });

  app.get<{ Params: { id: string }; Querystring: Record<string, never> }>('/api/v1/invoices/:id', {
    schema: {
      params: { type: 'object', required: ['id'], properties: { id: { type: 'string', format: 'uuid' } } },
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      response: { 200: invoiceResponseSchema },
    },
  }, async (request, reply) => {
    const invoice = await database.invoice.findFirst({
      where: { id: request.params.id, ownerId: request.authenticatedUserId! },
      select: invoiceSelect,
    });
    if (!invoice) {
      return reply.code(404).send({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
    }
    return serializeInvoice(invoice);
  });

  app.post<{ Body: DraftInput }>('/api/v1/invoices', {
    bodyLimit: 256 * 1024,
    preValidation: async (request) => {
      trimDescriptions(request.body);
    },
    schema: {
      body: draftBodySchema,
      response: {
        201: invoiceResponseSchema,
      },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    const calculated = calculateDraft(request.body);
    if (!calculated) {
      return reply.code(422).send({ error: { code: 'AMOUNT_LIMIT_EXCEEDED', message: 'Amount exceeds supported limit', details: [] } });
    }
    const { lines, totalMinor } = calculated;
    try {
      const invoice = await database.$transaction(async (tx) => {
        const customer = await tx.customer.findFirst({ where: { id: request.body.customerId, ownerId }, select: { id: true } });
        if (!customer) throw new CustomerUnavailable();
        return tx.invoice.create({
          data: { ownerId, customerId: customer.id, currency: request.body.currency, totalMinor, lines: { create: lines } },
          select: invoiceSelect,
        });
      });
      return reply.code(201).send(serializeInvoice(invoice));
    } catch (error) {
      if (error instanceof CustomerUnavailable) {
        return reply.code(404).send({ error: { code: 'CUSTOMER_NOT_FOUND', message: 'Customer not found', details: [] } });
      }
      throw error;
    }
  });

  app.patch<{ Body: DraftInput; Params: { id: string }; Querystring: Record<string, never> }>('/api/v1/invoices/:id', {
    bodyLimit: 256 * 1024,
    preValidation: async request => { trimDescriptions(request.body); },
    schema: {
      params: { type: 'object', required: ['id'], properties: { id: { type: 'string', format: 'uuid' } } },
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      body: draftBodySchema,
      response: { 200: invoiceResponseSchema },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    const calculated = calculateDraft(request.body);
    if (!calculated) {
      return reply.code(422).send({ error: { code: 'AMOUNT_LIMIT_EXCEEDED', message: 'Amount exceeds supported limit', details: [] } });
    }
    try {
      const invoice = await database.$transaction(async tx => {
        const locked = await lockInvoice(tx, request.params.id, ownerId);
        if (locked.status !== 'draft' || locked.finalizedAt !== null) throw new InvoiceNotEditable();
        const customer = await tx.customer.findFirst({ where: { id: request.body.customerId, ownerId }, select: { id: true } });
        if (!customer) throw new CustomerUnavailable();
        await tx.invoiceLine.deleteMany({ where: { invoiceId: locked.id, invoice: { ownerId } } });
        return tx.invoice.update({
          where: { id: locked.id, ownerId },
          data: {
            customerId: customer.id, currency: request.body.currency, totalMinor: calculated.totalMinor,
            lines: { create: calculated.lines },
          },
          select: invoiceSelect,
        });
      });
      return serializeInvoice(invoice);
    } catch (error) {
      if (error instanceof InvoiceUnavailable) {
        return reply.code(404).send({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
      }
      if (error instanceof InvoiceNotEditable) {
        return reply.code(409).send({ error: { code: 'INVOICE_NOT_EDITABLE', message: 'Invoice cannot be edited', details: [] } });
      }
      if (error instanceof CustomerUnavailable) {
        return reply.code(404).send({ error: { code: 'CUSTOMER_NOT_FOUND', message: 'Customer not found', details: [] } });
      }
      throw error;
    }
  });

  app.post<{ Params: { id: string }; Querystring: Record<string, never>; Body: Record<string, never> | undefined }>('/api/v1/invoices/:id/finalize', {
    bodyLimit: 1024,
    preValidation: async request => {
      if (request.body === undefined) request.body = {};
    },
    schema: {
      params: { type: 'object', required: ['id'], properties: { id: { type: 'string', format: 'uuid' } } },
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      body: { type: 'object', additionalProperties: false, properties: {} },
      response: { 200: invoiceResponseSchema },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    try {
      const invoice = await database.$transaction(async tx => {
        const locked = await lockInvoice(tx, request.params.id, ownerId);
        if (locked.finalizedAt !== null) throw new InvoiceAlreadyFinalized();
        if (locked.status !== 'draft') throw new InvoiceNotFinalizable();
        const lineCount = await tx.invoiceLine.count({ where: { invoiceId: locked.id, invoice: { ownerId } } });
        if (lineCount === 0) throw new InvoiceNotFinalizable();
        // UPDATE locks the owner's counter, serializing numbers across different invoices.
        const owner = await tx.user.update({
          where: { id: ownerId }, data: { invoiceSequence: { increment: 1n } }, select: { invoiceSequence: true },
        });
        return tx.invoice.update({
          where: { id: locked.id, ownerId },
          data: { number: `INV-${owner.invoiceSequence.toString().padStart(6, '0')}`, finalizedAt: new Date() },
          select: invoiceSelect,
        });
      });
      return serializeInvoice(invoice);
    } catch (error) {
      if (error instanceof InvoiceUnavailable) {
        return reply.code(404).send({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
      }
      if (error instanceof InvoiceAlreadyFinalized) {
        return reply.code(409).send({ error: { code: 'INVOICE_ALREADY_FINALIZED', message: 'Invoice is already finalized', details: [] } });
      }
      if (error instanceof InvoiceNotFinalizable) {
        return reply.code(409).send({ error: { code: 'INVOICE_NOT_FINALIZABLE', message: 'Invoice cannot be finalized', details: [] } });
      }
      throw error;
    }
  });

  app.post<{ Params: { id: string }; Querystring: Record<string, never>; Body: Record<string, never> | undefined }>('/api/v1/invoices/:id/mark-sent', {
    bodyLimit: 1024,
    preValidation: async request => {
      if (request.body === undefined) request.body = {};
    },
    schema: {
      params: { type: 'object', required: ['id'], properties: { id: { type: 'string', format: 'uuid' } } },
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      body: { type: 'object', additionalProperties: false, properties: {} },
      response: { 200: invoiceResponseSchema },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    try {
      const invoice = await database.$transaction(async tx => {
        const locked = await lockInvoice(tx, request.params.id, ownerId);
        if (locked.status === 'sent') throw new InvoiceAlreadySent();
        if (locked.status !== 'draft' || locked.finalizedAt === null) throw new InvoiceNotSendable();
        return tx.invoice.update({
          where: { id: locked.id, ownerId },
          data: { status: 'sent' },
          select: invoiceSelect,
        });
      });
      return serializeInvoice(invoice);
    } catch (error) {
      if (error instanceof InvoiceUnavailable) {
        return reply.code(404).send({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
      }
      if (error instanceof InvoiceAlreadySent) {
        return reply.code(409).send({ error: { code: 'INVOICE_ALREADY_SENT', message: 'Invoice is already sent', details: [] } });
      }
      if (error instanceof InvoiceNotSendable) {
        return reply.code(409).send({ error: { code: 'INVOICE_NOT_SENDABLE', message: 'Invoice cannot be marked as sent', details: [] } });
      }
      throw error;
    }
  });

  app.post<{ Params: { id: string }; Querystring: Record<string, never>; Body: Record<string, never> | undefined }>('/api/v1/invoices/:id/mark-paid', {
    bodyLimit: 1024,
    preValidation: async request => {
      if (request.body === undefined) request.body = {};
    },
    schema: {
      params: { type: 'object', required: ['id'], properties: { id: { type: 'string', format: 'uuid' } } },
      querystring: { type: 'object', additionalProperties: false, properties: {} },
      body: { type: 'object', additionalProperties: false, properties: {} },
      response: { 200: invoiceResponseSchema },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    try {
      const invoice = await database.$transaction(async tx => {
        const locked = await lockInvoice(tx, request.params.id, ownerId);
        if (locked.status === 'paid') {
          return tx.invoice.findUniqueOrThrow({ where: { id: locked.id, ownerId }, select: invoiceSelect });
        }
        if (locked.status !== 'sent') throw new InvoiceNotPayable();
        return tx.invoice.update({
          where: { id: locked.id, ownerId },
          data: { status: 'paid' },
          select: invoiceSelect,
        });
      });
      return serializeInvoice(invoice);
    } catch (error) {
      if (error instanceof InvoiceUnavailable) {
        return reply.code(404).send({ error: { code: 'INVOICE_NOT_FOUND', message: 'Invoice not found', details: [] } });
      }
      if (error instanceof InvoiceNotPayable) {
        return reply.code(409).send({ error: { code: 'INVOICE_NOT_PAYABLE', message: 'Invoice cannot be marked as paid', details: [] } });
      }
      throw error;
    }
  });
}
