# Siya Vastra — Enterprise AI-Powered Commerce & RBAC Platform (Backend API)

> **Production-grade Spring Boot 3.4 / Java 21 REST API** powering **Siya Vastra** — a full-stack luxury ethnic couture e-commerce platform with **Dual Gemini RAG AI Assistants**, **Multi-Tier Main/Sub-Admin RBAC**, **Razorpay UPI Payments**, **Cohort & Abandoned-Cart Analytics**, and **Immutable Security Audit Logging**.

[![Live Storefront](https://img.shields.io/badge/Storefront-siyavastra.in-8b1d2c?style=flat-square)](https://www.siyavastra.in)
[![Live API](https://img.shields.io/badge/Backend%20API-Render-46E3B7?style=flat-square&logo=render)](https://siya-vastra-backend.onrender.com)
[![Java](https://img.shields.io/badge/Java-21-orange?style=flat-square&logo=openjdk)](https://openjdk.org/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.4.1-brightgreen?style=flat-square&logo=springboot)](https://spring.io/projects/spring-boot)
[![Swagger](https://img.shields.io/badge/OpenAPI-Swagger%20UI-85EA2D?style=flat-square&logo=swagger)](https://siya-vastra-backend.onrender.com/swagger-ui.html)

---

## Live Production Links

- **Customer Storefront (Custom Domain):** https://www.siyavastra.in (Vercel: https://siya-vastra.vercel.app)
- **Admin Console:** https://www.siyavastra.in/admin
- **Backend API (Render):** https://siya-vastra-backend.onrender.com
- **Health Check:** https://siya-vastra-backend.onrender.com/api/health
- **Swagger / OpenAPI Docs:** https://siya-vastra-backend.onrender.com/swagger-ui.html
- **Frontend Repository:** [Ansharrmaa/Siya-Vastra-AI-Commerce-PWA](https://github.com/Ansharrmaa/Siya-Vastra-AI-Commerce-PWA)

---

## System Architecture

```mermaid
flowchart LR
  User["Customer / Admin (PWA · React + Vite)"] -->|HTTPS + JWT / HttpOnly Cookie| API["Spring Boot 3.4 REST API (Render)"]
  API -->|Spring Data JPA + HikariCP| DB[("TiDB Cloud MySQL")]
  API -->|RAG Context + Prompts| AI["Google Gemini RAG (gemini-3.5-flash-lite)"]
  API -->|Orders / UPI QR / Refunds| Pay["Razorpay Checkout & Webhooks"]
  API -->|OTP, Order & Restock Alerts| Mail["Google Apps Script HTTPS Mailer"]
```

---

## Key Engineering Highlights

### 1. Multi-Tier Admin RBAC & Immutable Audit Trail
- **Main Admin vs. Sub-Admin Hierarchy:** Root `MAIN_ADMIN` (`Ansh@siyavastra.com`) holds unrestricted access; `SUB_ADMIN` accounts are scoped to explicit permissions (`INVENTORY`, `ORDERS`, `PROMOTIONS`, `SUPPORT`, `REPORTS`, `ASK_AI`, `USERS`, `AUDIT_LOGS`).
- **API-Level Enforcement (`AdminPermissionInterceptor`):** Intercepts every `/admin/**` route and returns `403 Forbidden` if a Sub-Admin lacks the required module permission.
- **Account Safeguards:** Root Main Admin cannot be suspended or demoted; instant **Suspend / Reactivate** toggle (`PUT /admin/users/{id}/status`) blocks suspended logins immediately.
- **Security Audit Logs (`admin_audit_logs`):** Records `CREATE_ADMIN`, `MODIFY_USER`, `UPDATE_USER_STATUS`, `CREATE_COUPON`, `TOGGLE_COUPON`, `DELETE_COUPON`, `BULK_UPDATE_PRODUCTS`, `IMPORT_PRODUCTS_CSV`, `UPDATE_FULFILLMENT`, `UPDATE_TRACKING`, and `PROCESS_REFUND`.

### 2. Dual Gemini RAG AI Engines
- **Customer Shopping Concierge (`POST /api/chat`):** Catalog-synced RAG assistant (**Ask Siya**) providing tailored couture recommendations with clickable product cards.
- **Admin BI Analyst (`POST /admin/chat/ask`):** Real-time Business Intelligence service aggregating live DB metrics (14-day revenue, AOV, conversion rate, out-of-stock/low-stock SKUs, open tickets, active coupons, and customer cohorts) with deterministic local BI fallback.

### 3. Complete Order, Logistics & Payment Pipeline
- **Server-Authoritative Cart, Coupons & Checkout:** `CouponService` validates `FLAT` and `PERCENTAGE` promo codes (`PRIVE1500`, `FESTIVE15`, `SILK10`) strictly server-side.
- **Fulfillment, Courier AWB Tracking & Refunds:** Supports stage transitions (`CONFIRMED -> PACKED -> SHIPPED -> DELIVERED`), AWB/courier dispatch (`PUT /admin/orders/{orderNumber}/tracking`), and return/refund decisions (`PUT /admin/orders/{orderNumber}/refund`).
- **Automated Email Notifications:** Google Apps Script HTTPS Mailer delivers OTPs, order confirmations, shipment tracking updates, and back-in-stock alerts.

### 4. Bulk Catalog, Deduplication & Cohort Analytics
- **Bulk Operations & CSV Sync:** Batch price/stock updates (`PUT /admin/products/bulk`), RFC-4180 CSV export (`GET /admin/products/export-csv`), and CSV bulk import (`POST /admin/products/import-csv`).
- **Cohort & Abandonment Analytics (`GET /admin/reports/cohorts`):** Computes active abandoned cart value, checkout drop-offs, repeat-buyer rate, top customer LTV, and top products in customer bags.
- **Automatic Startup Deduplication & Heritage Atlas Seeding:** `DataInitializer` and `StateCoutureCatalogSeeds` seed flagship creations plus 18-state Heritage Atlas couture and run a global `seenUrls` deduplication pass on boot.
- **Lightweight Health Probes & OpenAPI:** Dedicated `/api/health` and `/health` endpoints for Render health checks, plus interactive API documentation via `springdoc-openapi` (`/swagger-ui.html`).

### 5. Security & Hardening
- **SQL Injection Protection:** Zero raw or string-concatenated SQL across all repositories; all queries use Spring Data JPA derived methods and parameterized `@Query` (`:namedParams`) compiled into JDBC `PreparedStatement` bound parameters. `ProductController` enforces `@Validated` + `@Size(max = 120)` bounds on string query filters, and `GlobalExceptionHandler` handles `ConstraintViolationException` with safe `400 Bad Request` responses (no stack traces or SQL details leaked).
- **Revocable JWT Sessions & Google OAuth:** Stateless `jjwt` (`0.12.6`) tokens with `AuthSessionRepository` (`jti` + `revokedAt`) for instant logout/reset revocation, BCrypt password hashing, and Google ID token verification (`/api/auth/google`, `/api/auth/google-client-id`).
- **Rate Limiting, OTP & CORS:** `Bucket4j` (`8.10.1`) + `Caffeine` (`3.1.8`) rate limiting on sensitive auth/chat endpoints, 5-minute OTP recovery expiry with attempt limits, and strict `FRONTEND_ORIGIN` CORS allowlist in `SecurityConfig` and `AuthenticationFilter`.

---

## Tech Stack

| Layer | Technology |
| :--- | :--- |
| **Framework** | Spring Boot 3.4.1, Java 21, Spring Security, Spring Data JPA, Flyway |
| **Database** | MySQL (Production via HikariCP) & H2 (Tests) |
| **Auth & Security** | JWT (`jjwt 0.12.6`, `HttpOnly` cookie + Bearer), Google OAuth 2.0, BCrypt, Bucket4j + Caffeine Rate Limiting, `@Validated` Input Bounds |
| **API Docs** | `springdoc-openapi-starter-webmvc-ui` (`2.7.0`) |
| **AI & RAG** | Hugging Face / Gemini RAG + live catalog & BI snapshot injection |
| **Payments & Mail** | Razorpay SDK (UPI QR / VPA), Transactional Mail (Brevo / Resend / Webhook) |

---

## Verification & Testing

```powershell
mvn clean test
```

- **SQL Injection Security Suite (`SqlInjectionProtectionTest`):** Verified `4/4` tests passing (`BUILD SUCCESS`) against `/api/v1/auth/login`, `/api/auth/login`, `/api/products`, and `/api/v1/auth/forgot-password` using tautology, `UNION SELECT`, comment, and stacked `DROP TABLE` payloads plus oversized query bounds.
- **Core Test Suites:** `AdminFeaturesTest`, `EcommerceIntegrationTest`, `AuthServiceTest`, `AuthControllerTest`, `JwtTokenProviderTest`, `EmailServiceTest`, `RagChatServiceTest`, `RegLogApplicationTests`, and `SqlInjectionProtectionTest`.
