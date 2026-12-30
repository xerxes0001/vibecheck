import { createClient } from "@supabase/supabase-js";

export const client = createClient("https://example.invalid", "public-key");
