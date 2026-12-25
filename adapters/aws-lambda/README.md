# AWS Lambda & Azure Functions Failover Adapters

The shared `sweeproute-api-http` (`axum` Router) and `sweeproute-cloud-server` binary run directly on:
- **AWS Lambda:** Wrap `build_router(state)` with `lambda_http::run(router)` or run the distroless `Dockerfile` on AWS App Runner / ECS Fargate with **AWS Secrets Manager** + **AWS KMS** implementing `PolicySigner`.
- **Azure Functions / Container Apps:** Deploy the exact same distroless `Dockerfile` with **Azure Key Vault** implementing `PolicySigner` and **Azure Database for PostgreSQL Flexible Server**.
