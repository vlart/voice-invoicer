import type { FastifyInstance } from 'fastify';
import type { createDatabase } from '../database.js';
import { protectWithSession } from '../auth/session.js';
import { Currency } from '../generated/prisma/client.js';
import type { Prisma } from '../generated/prisma/client.js';

const maxMoneyMinor = 9223372036854775807n;
const moneySchema = {
  type: 'string', maxLength: 19,
  pattern: '^(0|[1-9][0-9]*)$',
  // Exclude all non-digits, including the final newline allowed by a regex $ anchor.
  not: { pattern: '[^0-9]' },
};
const invoiceSelect = {
  id: true, customerId: true, currency: true, status: true, totalMinor: true, createdAt: true,
  lines: {
    orderBy: { position: 'asc' },
    select: { id: true, position: true, description: true, quantity: true, unitPriceMinor: true, lineTotalMinor: true },
  },
} as const;

type PublicInvoice = Prisma.InvoiceGetPayload<{ select: typeof invoiceSelect }>;

function serializeInvoice(invoice: PublicInvoice) {
  return { invoice: {
    id: invoice.id, customerId: invoice.customerId, currency: invoice.currency, status: invoice.status,
    totalMinor: invoice.totalMinor.toString(), createdAt: invoice.createdAt,
    lines: invoice.lines.map(line => ({
      id: line.id, position: line.position, description: line.description, quantity: line.quantity,
      unitPriceMinor: line.unitPriceMinor.toString(), lineTotalMinor: line.lineTotalMinor.toString(),
    })),
  } };
}

const invoiceResponseSchema = {
  type: 'object', additionalProperties: false, required: ['invoice'],
  properties: {
    invoice: {
      type: 'object', additionalProperties: false,
      required: ['id', 'customerId', 'currency', 'status', 'totalMinor', 'createdAt', 'lines'],
      properties: {
        id: { type: 'string', format: 'uuid' }, customerId: { type: 'string', format: 'uuid' },
        currency: { type: 'string', enum: Object.values(Currency) }, status: { type: 'string', const: 'draft' },
        totalMinor: moneySchema, createdAt: { type: 'string', format: 'date-time' },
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

type DraftInput = {
  customerId: string;
  currency: Currency;
  lines: { description: string; quantity: number; unitPriceMinor: string }[];
};
class CustomerUnavailable extends Error {}

export async function registerInvoiceRoutes(app: FastifyInstance, database: ReturnType<typeof createDatabase>) {
  protectWithSession(app, database);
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
      if (Array.isArray(request.body?.lines)) {
        for (const line of request.body.lines) {
          if (line && typeof line.description === 'string') line.description = line.description.trim();
        }
      }
    },
    schema: {
      body: {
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
      },
      response: {
        201: invoiceResponseSchema,
      },
    },
  }, async (request, reply) => {
    const ownerId = request.authenticatedUserId!;
    const lines = request.body.lines.map((line, position) => {
      const unitPriceMinor = BigInt(line.unitPriceMinor);
      return {
        description: line.description, quantity: line.quantity, unitPriceMinor, position,
        lineTotalMinor: unitPriceMinor * BigInt(line.quantity),
      };
    });
    const totalMinor = lines.reduce((sum, line) => sum + line.lineTotalMinor, 0n);
    if (totalMinor > maxMoneyMinor || lines.some(line => line.unitPriceMinor > maxMoneyMinor || line.lineTotalMinor > maxMoneyMinor)) {
      return reply.code(422).send({ error: { code: 'AMOUNT_LIMIT_EXCEEDED', message: 'Amount exceeds supported limit', details: [] } });
    }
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
}
