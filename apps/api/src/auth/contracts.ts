export type Credentials = { email: string; password: string };

export const credentialsBodySchema = {
  type: 'object', additionalProperties: false, required: ['email', 'password'],
  properties: {
    email: { type: 'string', format: 'email', maxLength: 254 },
    password: { type: 'string', minLength: 15, maxLength: 128 },
  },
};

export function normalizeEmail(request: { body: Credentials }) {
  if (request.body && typeof request.body.email === 'string') {
    request.body.email = request.body.email.trim().toLowerCase();
  }
}

export const publicUserSelect = { id: true, email: true, createdAt: true } as const;

export const userResponseSchema = {
  type: 'object', additionalProperties: false, required: ['user'],
  properties: {
    user: {
      type: 'object', additionalProperties: false, required: ['id', 'email', 'createdAt'],
      properties: {
        id: { type: 'string', format: 'uuid' },
        email: { type: 'string' },
        createdAt: { type: 'string', format: 'date-time' },
      },
    },
  },
};
