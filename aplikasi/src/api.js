import * as SecureStore from "expo-secure-store";
import { API_URL } from "./config";

const TOKEN_KEY = "token";
const TIMEOUT_MS = 15000;

export function saveToken(token) {
  return SecureStore.setItemAsync(TOKEN_KEY, token, { keychainAccessible: SecureStore.AFTER_FIRST_UNLOCK });
}

export function clearToken() {
  return SecureStore.deleteItemAsync(TOKEN_KEY);
}

export async function api(path, body) {
  const token = await SecureStore.getItemAsync(TOKEN_KEY);
  const headers = { Accept: "application/json" };
  if (body) {
    headers["Content-Type"] = "application/json";
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(API_URL + path, {
      method: body ? "POST" : "GET",
      headers,
      body: body ? JSON.stringify(body) : undefined,
      signal: controller.signal
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.message || `Server menjawab ${response.status}`);
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}
