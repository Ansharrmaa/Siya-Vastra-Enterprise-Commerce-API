package com.auth.reglog.controller;

import com.auth.reglog.dto.request.StockAlertRequest;
import com.auth.reglog.dto.response.ApiResponse;
import com.auth.reglog.dto.response.ProductCatalogResponse;
import com.auth.reglog.dto.response.ProductResponse;
import com.auth.reglog.entity.User;
import com.auth.reglog.service.ProductService;
import com.auth.reglog.service.StockAlertService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.math.BigDecimal;
import java.util.List;
import java.util.Map;

/**
 * REST controller for products.
 * Public catalog reads & back-in-stock subscriptions; attaches user context when signed in.
 */
@Validated
@RestController
@RequestMapping("/api/products")
@Tag(name = "Products", description = "Product catalog operations")
public class ProductController {

    private final ProductService productService;
    private final StockAlertService stockAlertService;

    public ProductController(ProductService productService, StockAlertService stockAlertService) {
        this.productService = productService;
        this.stockAlertService = stockAlertService;
    }

    @GetMapping
    @Operation(
        summary = "List all products",
        description = "Returns products optionally filtered by category, search query, price bounds, availability, and sort order."
    )
    public ResponseEntity<ProductCatalogResponse> getAllProducts(
            @Parameter(description = "Filter by category name (optional)")
            @RequestParam(value = "category", required = false) @Size(max = 120) String category,
            @Parameter(description = "Filter by category ID (optional)")
            @RequestParam(value = "categoryId", required = false) Long categoryId,
            @Parameter(description = "Search query across product name, description, and category")
            @RequestParam(value = "q", required = false) @Size(max = 120) String q,
            @Parameter(description = "Minimum price filter")
            @RequestParam(value = "minPrice", required = false) BigDecimal minPrice,
            @Parameter(description = "Maximum price filter")
            @RequestParam(value = "maxPrice", required = false) BigDecimal maxPrice,
            @Parameter(description = "Only include in-stock products")
            @RequestParam(value = "inStockOnly", required = false) Boolean inStockOnly,
            @Parameter(description = "Sort order: price_asc, price_desc, newest")
            @RequestParam(value = "sort", required = false) @Size(max = 120) String sort,
            @Parameter(description = "Audience filter: WOMEN, MEN, UNISEX")
            @RequestParam(value = "audience", required = false) @Size(max = 120) String audience,
            @Parameter(description = "Occasion filter: Bridal, Festive & Diwali, Wedding Guest, Puja & Temple")
            @RequestParam(value = "occasion", required = false) @Size(max = 120) String occasion,
            @Parameter(description = "Filter by Indian origin state (optional)")
            @RequestParam(value = "state", required = false) @Size(max = 120) String state,
            @Parameter(description = "Include 18-state Heritage Atlas archive products")
            @RequestParam(value = "includeStateArchive", required = false) Boolean includeStateArchive,
            HttpServletRequest request
    ) {
        // Extract logged-in username if authenticated
        String username = "anonymous";
        Object userObj = request.getAttribute("currentUser");
        if (userObj instanceof User u) {
            username = u.getUsername();
        } else {
            Authentication auth = SecurityContextHolder.getContext().getAuthentication();
            if (auth != null && auth.isAuthenticated()) {
                username = auth.getName();
            }
        }

        List<ProductResponse> products = productService.getAllProducts(
                category, categoryId, q, minPrice, maxPrice, inStockOnly, sort, audience, occasion, state, includeStateArchive
        );
        ProductCatalogResponse response = new ProductCatalogResponse(username, products);
        return ResponseEntity.ok(response);
    }

    @GetMapping("/{id}")
    @Operation(summary = "Get product detail", description = "Returns detailed product information by ID.")
    public ResponseEntity<ProductResponse> getProductById(@PathVariable("id") Long id) {
        return ResponseEntity.ok(productService.getProductById(id));
    }

    @PostMapping("/{id}/stock-alerts")
    @Operation(
        summary = "Subscribe to Back-in-Stock email alert",
        description = "Registers a shopper email for automatic notification when an out-of-stock creation is restocked."
    )
    public ResponseEntity<ApiResponse> subscribeStockAlert(
            @PathVariable("id") Long id,
            @Valid @RequestBody StockAlertRequest body,
            HttpServletRequest request
    ) {
        String customerName = body.getCustomerName();
        if ((customerName == null || customerName.isBlank())
                && request.getAttribute("currentUser") instanceof User u) {
            customerName = u.getFullName() != null && !u.getFullName().isBlank()
                    ? u.getFullName()
                    : u.getUsername();
        }
        Map<String, Object> result = stockAlertService.subscribe(id, body.getEmail(), customerName);
        return ResponseEntity.ok(ApiResponse.of(String.valueOf(result.get("message")), result));
    }

    @GetMapping("/{id}/stock-alerts/status")
    @Operation(summary = "Check Back-in-Stock alert subscription status")
    public ResponseEntity<ApiResponse> getStockAlertStatus(
            @PathVariable("id") Long id,
            @RequestParam(value = "email", required = false) String email,
            HttpServletRequest request
    ) {
        String resolvedEmail = email;
        if ((resolvedEmail == null || resolvedEmail.isBlank())
                && request.getAttribute("currentUser") instanceof User u) {
            resolvedEmail = u.getEmail();
        }
        boolean subscribed = stockAlertService.isSubscribed(id, resolvedEmail);
        return ResponseEntity.ok(ApiResponse.of("Stock alert status", Map.of("subscribed", subscribed)));
    }
}
