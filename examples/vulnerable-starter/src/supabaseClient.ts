// Intentionally vulnerable client module demonstrating key leakage caught offline.
export const supabaseConfig = {
  url: process.env.EXPO_PUBLIC_SUPABASE_URL ?? "",
  privilegedKey: process.env.EXPO_PUBLIC_SUPABASE_SERVICE_ROLE_KEY ?? "",
};
