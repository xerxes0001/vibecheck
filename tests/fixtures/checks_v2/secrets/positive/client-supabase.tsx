"use client";

import { createClient } from "@supabase/supabase-js";

const service = process.env.SUPABASE_SERVICE_ROLE_KEY;
const client = createClient("https://example.supabase.co", service);
const stripeKey = process.env.NEXT_PUBLIC_STRIPE_SECRET;
