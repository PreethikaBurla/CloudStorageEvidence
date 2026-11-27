const userClients = new Map();

export function addSseClient(userId, req, res) {
  res.writeHead(200, {
    'Content-Type': 'text/event-stream',
    'Cache-Control': 'no-cache, no-transform',
    Connection: 'keep-alive',
    'X-Accel-Buffering': 'no',
  });

  if (!userClients.has(userId)) {
    userClients.set(userId, new Set());
  }
  const clients = userClients.get(userId);
  const client = { id: Math.random().toString(36).slice(2), res };
  clients.add(client);

  const send = (event, data) => {
    try {
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    } catch {
      // Ignore broken pipe; cleanup happens on close
    }
  };

  send('connected', {
    clientCount: clients.size,
    timestamp: new Date().toISOString(),
  });

  // Broadcast updated active session count to all tabs of this user
  emitToUser(userId, 'presence', { clientCount: clients.size });

  const heartbeat = setInterval(() => {
    try {
      res.write(':ping\n\n');
    } catch {
      clearInterval(heartbeat);
    }
  }, 20000);

  req.on('close', () => {
    clearInterval(heartbeat);
    clients.delete(client);
    if (clients.size === 0) {
      userClients.delete(userId);
    } else {
      emitToUser(userId, 'presence', { clientCount: clients.size });
    }
  });
}

export function emitToUser(userId, event, data = {}) {
  const clients = userClients.get(userId);
  if (!clients || clients.size === 0) return;
  const payload = `event: ${event}\ndata: ${JSON.stringify({ ...data, timestamp: new Date().toISOString() })}\n\n`;
  for (const client of clients) {
    try {
      client.res.write(payload);
    } catch {
      // Client disconnected
    }
  }
}

export function emitToUsers(userIds, event, data = {}) {
  const unique = new Set(userIds.filter(Boolean));
  for (const userId of unique) {
    emitToUser(userId, event, data);
  }
}

export function getClientCount(userId) {
  return userClients.get(userId)?.size ?? 0;
}
