CREATE TABLE "machine_coverage" (
	"machine_id" text NOT NULL,
	"agent" text NOT NULL,
	"detected" boolean DEFAULT false NOT NULL,
	"sessions" integer DEFAULT 0 NOT NULL,
	"events" integer DEFAULT 0 NOT NULL,
	"last_observed_at" timestamp with time zone,
	"hook_installed" boolean DEFAULT false NOT NULL,
	"diagnostics" jsonb NOT NULL,
	"reported_at" timestamp with time zone DEFAULT now() NOT NULL,
	CONSTRAINT "machine_coverage_machine_id_agent_pk" PRIMARY KEY("machine_id","agent")
);
--> statement-breakpoint
CREATE INDEX "machine_coverage_agent_idx" ON "machine_coverage" USING btree ("agent");--> statement-breakpoint
CREATE INDEX "machine_coverage_last_idx" ON "machine_coverage" USING btree ("last_observed_at");
