// SPDX-FileCopyrightText: 2026 Contributors to the CitrineOS Project
//
// SPDX-License-Identifier: Apache-2.0
import * as path from 'path';
import * as tls from 'tls';
import type { AddressInfo, Socket } from 'net';
import { OCPPVersion, type WebsocketServerConfig } from '@citrineos/types';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WebSocket } from 'ws';
import { type AuthenticationOptions, CacheNamespace, MemoryCache } from '@citrineos/base';
import {
  ConnectedStationFilter,
  ConnectionNotFoundError,
  WebsocketNetworkConnection,
} from '@/transport/index.js';
import type { IncomingMessage } from 'http';
import { createTestContainer, mockDeps } from '@test/test-container.js';

const STATION_ID = 'CS001';

function aWebsocketServerConfig(overrides?: Partial<WebsocketServerConfig>): WebsocketServerConfig {
  return {
    id: 'ws-test',
    host: '127.0.0.1',
    port: 0,
    pingInterval: 60,
    protocols: [OCPPVersion.OCPP2_0_1],
    securityProfile: 0,
    allowUnknownChargingStations: false,
    tenantId: 1,
    dynamicTenantResolution: false,
    ...overrides,
  };
}

describe('WebsocketNetworkConnection', () => {
  const { logger } = createTestContainer();
  let networkConnection: WebsocketNetworkConnection | undefined;
  let client: WebSocket | undefined;

  afterEach(async () => {
    client?.terminate();
    await networkConnection?.shutdown();
  });

  async function extensionsNegotiatedWith(config: WebsocketServerConfig): Promise<string> {
    networkConnection = new WebsocketNetworkConnection(
      mockDeps<typeof WebsocketNetworkConnection>({
        logger,
        router: {},
        authenticator: { authenticate: vi.fn().mockResolvedValue({ identifier: STATION_ID }) },
        doesChargingStationExistByOcppConnectionName: vi.fn().mockResolvedValue(false),
        messagesExchangeSink: { record: vi.fn().mockResolvedValue({ delivered: true }) },
      }),
    );
    await networkConnection.addWebsocketServer(config);
    const { port } = networkConnection.getHttpServers().get(config.id)?.address() as AddressInfo;

    const station = new WebSocket(`ws://127.0.0.1:${port}/${STATION_ID}`, OCPPVersion.OCPP2_0_1, {
      perMessageDeflate: true,
    });
    client = station;
    return new Promise((resolve, reject) => {
      station.once('open', () => resolve(station.extensions));
      station.once('error', reject);
    });
  }

  it('negotiates permessage-deflate with a station that offers it', async () => {
    const extensions = await extensionsNegotiatedWith(aWebsocketServerConfig());

    expect(extensions).toContain('permessage-deflate');
  });

  it('does not negotiate permessage-deflate when the server turns it off', async () => {
    const extensions = await extensionsNegotiatedWith(
      aWebsocketServerConfig({ perMessageDeflate: false }),
    );

    expect(extensions).toBe('');
  });

  describe('TLS handshake', () => {
    const resource = (name: string) => path.resolve(__dirname, `../../resources/${name}`);

    async function startTlsServer(securityProfile: number) {
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router: {},
          fileStorage: { exists: vi.fn().mockResolvedValue(false), getFile: vi.fn() },
          messagesExchangeSink: { record: vi.fn().mockResolvedValue({ delivered: true }) },
        }),
      );
      const config = aWebsocketServerConfig({
        securityProfile,
        tlsKeyFilePath: resource('LeafKeySample.pem'),
        tlsCertificateChainFilePath: resource('LeafCertificateSample.pem'),
      });
      await networkConnection.addWebsocketServer(config);
      const { port } = networkConnection.getHttpServers().get(config.id)?.address() as AddressInfo;
      return { config, port };
    }

    function handshake(port: number, servername?: string): Promise<string> {
      return new Promise((resolve, reject) => {
        const socket = tls.connect({
          host: '127.0.0.1',
          port,
          servername: servername ?? '',
          rejectUnauthorized: false,
        });
        socket.once('secureConnect', () => {
          const subject = String(socket.getPeerCertificate().subject.CN);
          socket.destroy();
          resolve(subject);
        });
        socket.once('error', reject);
      });
    }

    it('serves the configured certificate to a client that sends SNI', async () => {
      const { port } = await startTlsServer(2);
      await expect(handshake(port, 'csms.example.com')).resolves.toBeTruthy();
    });

    it('serves the configured certificate to a client that sends no SNI', async () => {
      const { port } = await startTlsServer(2);
      const withSni = await handshake(port, 'csms.example.com');
      await expect(handshake(port)).resolves.toBe(withSni);
    });

    it('keeps serving clients without SNI after a certificate reload', async () => {
      const { config, port } = await startTlsServer(2);
      await networkConnection!.reloadTlsCertificates(config.id);
      await expect(handshake(port)).resolves.toBeTruthy();
    });
  });

  describe('connection lifecycle', () => {
    const IDENTIFIER = `1:${STATION_ID}`;

    function aConnectedStation(router: Record<string, unknown>, cache: Record<string, unknown>) {
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router,
          cache,
          authenticator: { authenticate: vi.fn().mockResolvedValue({ identifier: STATION_ID }) },
          doesChargingStationExistByOcppConnectionName: vi.fn().mockResolvedValue(true),
          messagesExchangeSink: { record: vi.fn().mockResolvedValue({ delivered: true }) },
        }),
      );
      return networkConnection;
    }

    async function connect(connection: WebsocketNetworkConnection): Promise<WebSocket> {
      const config = aWebsocketServerConfig();
      await connection.addWebsocketServer(config);
      const { port } = connection.getHttpServers().get(config.id)?.address() as AddressInfo;
      const station = new WebSocket(`ws://127.0.0.1:${port}/${STATION_ID}`, OCPPVersion.OCPP2_0_1);
      client = station;
      await new Promise((resolve, reject) => {
        station.once('open', resolve);
        station.once('error', reject);
      });
      return station;
    }

    function holdsSocket(connection: WebsocketNetworkConnection): boolean {
      return (
        connection as unknown as { _identifierConnections: Map<string, unknown> }
      )._identifierConnections.has(IDENTIFIER);
    }

    function aCache() {
      return {
        setIfNotExist: vi.fn().mockResolvedValue(true),
        get: vi.fn().mockResolvedValue(null),
        remove: vi.fn().mockResolvedValue(null),
        updateExpiration: vi.fn().mockResolvedValue(true),
      };
    }

    it('holds the socket before registering, so messages bound to it can be sent', async () => {
      let heldAtRegistration: boolean | undefined;
      const router = {
        registerConnection: vi.fn(async () => {
          heldAtRegistration = holdsSocket(connection);
          return true;
        }),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      const connection = aConnectedStation(router, aCache());

      await connect(connection);
      await vi.waitFor(() => expect(router.registerConnection).toHaveBeenCalled());

      expect(heldAtRegistration).toBe(true);
    });

    it('lets go of the socket when registering fails', async () => {
      const router = {
        registerConnection: vi.fn().mockResolvedValue(false),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      const connection = aConnectedStation(router, aCache());

      await connect(connection);
      await vi.waitFor(() => expect(router.registerConnection).toHaveBeenCalled());

      await vi.waitFor(() => expect(holdsSocket(connection)).toBe(false));
    });

    it('unbinds the station before releasing its connection slot', async () => {
      const cache = aCache();
      const router = {
        registerConnection: vi.fn().mockResolvedValue(true),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      const connection = aConnectedStation(router, cache);
      const station = await connect(connection);
      await vi.waitFor(() => expect(holdsSocket(connection)).toBe(true));
      station.close();
      await vi.waitFor(() =>
        expect(cache.remove).toHaveBeenCalledWith(IDENTIFIER, CacheNamespace.Connections),
      );

      const [deregisteredAt] = router.deregisterConnection.mock.invocationCallOrder;
      const [releasedAt] = cache.remove.mock.invocationCallOrder;
      expect(deregisteredAt).toBeLessThan(releasedAt);
    });

    it('throws ConnectionNotFoundError for a station whose websocket is not here', async () => {
      const cache = aCache();
      cache.get.mockResolvedValue('{"id":"ws-other"}');
      const connection = aConnectedStation({}, cache);

      await expect(connection.sendMessage(IDENTIFIER, 'payload')).rejects.toBeInstanceOf(
        ConnectionNotFoundError,
      );
    });

    function deferred<T>() {
      let resolve!: (value: T) => void;
      const promise = new Promise<T>((res) => {
        resolve = res;
      });
      return { promise, resolve };
    }

    function aStatefulCache() {
      const cache = new MemoryCache();
      return {
        cache,
        setIfNotExist: vi.spyOn(cache, 'setIfNotExist'),
        remove: vi.spyOn(cache, 'remove'),
      };
    }

    async function startServerWithSocketTracker(connection: WebsocketNetworkConnection) {
      const config = aWebsocketServerConfig();
      await connection.addWebsocketServer(config);
      const server = connection.getHttpServers().get(config.id)!;
      const { port } = server.address() as AddressInfo;
      const openClient = async () => {
        const serverSocketClosed = new Promise<void>((resolve) => {
          server.once('connection', (socket: Socket) => {
            socket.once('close', () => setImmediate(() => setImmediate(resolve)));
          });
        });
        const station = new WebSocket(
          `ws://127.0.0.1:${port}/${STATION_ID}`,
          OCPPVersion.OCPP2_0_1,
        );
        client = station;
        await new Promise((resolve, reject) => {
          station.once('open', resolve);
          station.once('error', reject);
        });
        return { station, serverSocketClosed };
      };
      return { port, openClient };
    }

    it('aborts setup without claiming a slot when the client closes before setIfNotExist', async () => {
      const existsGate = deferred<boolean>();
      const { cache, setIfNotExist, remove } = aStatefulCache();
      const router = {
        registerConnection: vi.fn().mockResolvedValue(true),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      const record = vi.fn().mockResolvedValue({ delivered: true });
      const exists = vi.fn().mockReturnValue(existsGate.promise);
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router,
          cache,
          authenticator: { authenticate: vi.fn().mockResolvedValue({ identifier: STATION_ID }) },
          doesChargingStationExistByOcppConnectionName: exists,
          messagesExchangeSink: { record },
        }),
      );
      const { openClient } = await startServerWithSocketTracker(networkConnection);

      const { station, serverSocketClosed } = await openClient();
      await vi.waitFor(() => expect(exists).toHaveBeenCalledTimes(1));
      station.terminate();
      await serverSocketClosed;
      existsGate.resolve(true);
      await new Promise((resolve) => setImmediate(resolve));

      expect(setIfNotExist).not.toHaveBeenCalled();
      expect(remove).not.toHaveBeenCalled();
      expect(router.registerConnection).not.toHaveBeenCalled();
      expect(router.deregisterConnection).not.toHaveBeenCalled();
      expect(holdsSocket(networkConnection)).toBe(false);
      expect(record).not.toHaveBeenCalled();
    });

    it('releases the cache slot when the client closes while setIfNotExist is pending', async () => {
      const claimGate = deferred<boolean>();
      const { cache, setIfNotExist, remove } = aStatefulCache();
      setIfNotExist.mockImplementationOnce(async (key, value, namespace, ttl) => {
        const stored = await MemoryCache.prototype.setIfNotExist.call(
          cache,
          key,
          value,
          namespace,
          ttl,
        );
        await claimGate.promise;
        return stored;
      });
      const router = {
        registerConnection: vi.fn().mockResolvedValue(true),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router,
          cache,
          authenticator: { authenticate: vi.fn().mockResolvedValue({ identifier: STATION_ID }) },
          doesChargingStationExistByOcppConnectionName: vi.fn().mockResolvedValue(true),
          messagesExchangeSink: { record: vi.fn().mockResolvedValue({ delivered: true }) },
        }),
      );
      const { openClient } = await startServerWithSocketTracker(networkConnection);

      const { station, serverSocketClosed } = await openClient();
      await vi.waitFor(() => expect(setIfNotExist).toHaveBeenCalledTimes(1));
      station.terminate();
      await serverSocketClosed;
      claimGate.resolve(true);

      await vi.waitFor(() =>
        expect(remove).toHaveBeenCalledWith(IDENTIFIER, CacheNamespace.Connections),
      );
      expect(await cache.get(IDENTIFIER, CacheNamespace.Connections)).toBeNull();
      expect(router.registerConnection).not.toHaveBeenCalled();
      expect(router.deregisterConnection).not.toHaveBeenCalled();
      expect(holdsSocket(networkConnection)).toBe(false);
    });

    it('deregisters and releases the slot when the client closes during registerConnection', async () => {
      const registerGate = deferred<boolean>();
      const { cache, remove } = aStatefulCache();
      const connectedFilter = new ConnectedStationFilter(
        mockDeps<typeof ConnectedStationFilter>({ cache, logger }),
      );
      const router = {
        registerConnection: vi
          .fn()
          .mockReturnValueOnce(registerGate.promise)
          .mockResolvedValueOnce(true),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      const record = vi.fn().mockResolvedValue({ delivered: true });
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router,
          cache,
          authenticator: {
            authenticate: async (
              req: IncomingMessage,
              tenantId: number,
              options: AuthenticationOptions,
            ) => {
              await connectedFilter.authenticate(tenantId, STATION_ID, req, options);
              return { identifier: STATION_ID };
            },
          },
          doesChargingStationExistByOcppConnectionName: vi.fn().mockResolvedValue(true),
          getMaxChargingStationsForTenant: vi.fn().mockResolvedValue(1),
          messagesExchangeSink: { record },
        }),
      );
      const { openClient } = await startServerWithSocketTracker(networkConnection);

      const { station: abandoned, serverSocketClosed } = await openClient();
      await vi.waitFor(() => expect(router.registerConnection).toHaveBeenCalledTimes(1));
      abandoned.terminate();
      await serverSocketClosed;
      registerGate.resolve(true);

      await vi.waitFor(() =>
        expect(remove).toHaveBeenCalledWith(IDENTIFIER, CacheNamespace.Connections),
      );
      expect(await cache.get(IDENTIFIER, CacheNamespace.Connections)).toBeNull();
      expect(router.deregisterConnection).toHaveBeenCalledWith(1, STATION_ID);
      expect(router.deregisterConnection.mock.invocationCallOrder[0]).toBeLessThan(
        remove.mock.invocationCallOrder[0],
      );
      expect(holdsSocket(networkConnection)).toBe(false);
      expect(record.mock.calls.some(([event]) => event?.type === 'Open')).toBe(false);

      // A reconnect for the same identity (and with tenant limit = 1) must succeed immediately.
      await openClient();
      await vi.waitFor(() =>
        expect(record.mock.calls.filter(([event]) => event?.type === 'Open')).toHaveLength(1),
      );
      expect(holdsSocket(networkConnection)).toBe(true);
    });

    it('keeps an existing connection when a replacement closes before claiming the slot', async () => {
      const existsGate = deferred<boolean>();
      const exists = vi.fn().mockResolvedValueOnce(true).mockReturnValueOnce(existsGate.promise);
      const cache = aCache();
      const router = {
        registerConnection: vi.fn().mockResolvedValue(true),
        deregisterConnection: vi.fn().mockResolvedValue(true),
      };
      networkConnection = new WebsocketNetworkConnection(
        mockDeps<typeof WebsocketNetworkConnection>({
          logger,
          router,
          cache,
          authenticator: { authenticate: vi.fn().mockResolvedValue({ identifier: STATION_ID }) },
          doesChargingStationExistByOcppConnectionName: exists,
          messagesExchangeSink: { record: vi.fn().mockResolvedValue({ delivered: true }) },
        }),
      );
      const { openClient } = await startServerWithSocketTracker(networkConnection);

      const { station: first } = await openClient();
      await vi.waitFor(() => expect(holdsSocket(networkConnection!)).toBe(true));

      const { station: replacement, serverSocketClosed } = await openClient();
      await vi.waitFor(() => expect(exists).toHaveBeenCalledTimes(2));
      replacement.terminate();
      await serverSocketClosed;
      existsGate.resolve(true);
      await new Promise((resolve) => setImmediate(resolve));

      expect(first.readyState).toBe(WebSocket.OPEN);
      expect(router.deregisterConnection).not.toHaveBeenCalled();
      expect(holdsSocket(networkConnection)).toBe(true);
      first.terminate();
    });
  });
});
