-- CreateTable
CREATE TABLE "sso_provider" (
    "sso_provider_id" UUID NOT NULL,
    "issuer" VARCHAR(2183) NOT NULL,
    "oidc_config" TEXT,
    "saml_config" TEXT,
    "user_id" UUID,
    "provider_id" VARCHAR(255) NOT NULL,
    "organization_id" VARCHAR(255),
    "domain" VARCHAR(255) NOT NULL,

    CONSTRAINT "sso_provider_pkey" PRIMARY KEY ("sso_provider_id")
);

-- CreateIndex
CREATE UNIQUE INDEX "sso_provider_provider_id_key" ON "sso_provider"("provider_id");
