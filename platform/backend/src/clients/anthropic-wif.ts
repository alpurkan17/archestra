import fs from "node:fs";
import config from "@/config";
import logger from "@/logging";

interface AnthropicTokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

interface CachedToken {
  token: string;
  expiresAt: number;
}

/**
 * Check if Anthropic Workload Identity Federation is enabled.
 */
export function isAnthropicWifEnabled(): boolean {
  return config.llm.anthropic.wif.enabled;
}

/**
 * Provides short-lived Anthropic access tokens by exchanging an IdP-issued JWT
 * via the OAuth 2.0 token endpoint using the jwt-bearer grant (RFC 7523).
 *
 * Tokens are cached and automatically refreshed before expiry.
 */
class AnthropicWifTokenProvider {
  private cachedToken: CachedToken | null = null;

  async getToken(): Promise<string> {
    const now = Date.now();

    if (this.cachedToken && now < this.cachedToken.expiresAt) {
      return this.cachedToken.token;
    }

    const token = await this.exchangeToken();
    return token;
  }

  private async exchangeToken(): Promise<string> {
    const wifConfig = config.llm.anthropic.wif;

    const identityToken = fs.readFileSync(wifConfig.identityTokenFile, "utf-8").trim();

    const baseUrl = config.llm.anthropic.baseUrl.replace(/\/+$/, "");
    const tokenUrl = `${baseUrl}/v1/oauth/token`;

    logger.info("Exchanging IdP JWT for Anthropic access token via WIF");

    const response = await fetch(tokenUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
        assertion: identityToken,
        federation_rule_id: wifConfig.federationRuleId,
        organization_id: wifConfig.organizationId,
        service_account_id: wifConfig.serviceAccountId,
        workspace_id: wifConfig.workspaceId,
      }),
    });

    if (!response.ok) {
      const errorBody = await response.text();
      logger.error(
        { status: response.status, errorBody },
        "Anthropic WIF token exchange failed",
      );
      throw new Error(
        `Anthropic WIF token exchange failed: ${response.status} ${errorBody}`,
      );
    }

    const data = (await response.json()) as AnthropicTokenResponse;
    const expiresInMs = data.expires_in * 1000;
    const bufferMs = 120_000; // Refresh 2 minutes before expiry
    this.cachedToken = {
      token: data.access_token,
      expiresAt: Date.now() + expiresInMs - bufferMs,
    };

    logger.info(
      { expiresIn: data.expires_in },
      "Obtained Anthropic access token via WIF",
    );

    return data.access_token;
  }
}

export const anthropicWifTokenProvider = new AnthropicWifTokenProvider();

/**
 * Creates a fetch wrapper that injects an Anthropic WIF-obtained access token
 * into the Authorization header on every request.
 */
export function createAnthropicWifFetch(
  baseFetch: typeof globalThis.fetch | undefined,
): typeof globalThis.fetch {
  return async (input, init) => {
    const token = await anthropicWifTokenProvider.getToken();
    const headers = new Headers(init?.headers);
    headers.set("Authorization", `Bearer ${token}`);

    const fetchFn = baseFetch ?? globalThis.fetch;
    return fetchFn(input, { ...init, headers });
  };
}
