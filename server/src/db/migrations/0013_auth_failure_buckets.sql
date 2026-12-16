CREATE TABLE "auth_failure_buckets" (
	"bucket_key" text PRIMARY KEY NOT NULL,
	"failure_count" integer DEFAULT 0 NOT NULL,
	"window_started_at" timestamp with time zone NOT NULL,
	"expires_at" timestamp with time zone NOT NULL
);
--> statement-breakpoint
CREATE INDEX "auth_failure_buckets_expiry_idx" ON "auth_failure_buckets" USING btree ("expires_at");