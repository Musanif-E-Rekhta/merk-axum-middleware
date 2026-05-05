# merk-axum-middleware

Axum `BearerAuth` extractor that validates a JWT into `merk_auth::Claims`. Newtyped wrapper keeps `Claims` a plain data type usable outside axum.

```rust
impl JwtSecret for AppState {
    fn jwt_secret(&self) -> &str { &self.config.jwt_secret }
}

async fn me(BearerAuth(claims): BearerAuth) -> impl IntoResponse {
    Json(json!({ "user": claims.sub }))
}
```

Returns 401 on missing/invalid token, 403 when claims have `state != "active"`.

## License

CC0-1.0
