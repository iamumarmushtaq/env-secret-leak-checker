// Demo API client. The token below is a FAKE JWT (its signature is just text).
const API_URL = "https://api.example.test/v1";
const authToken = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJkZW1vLXVzZXIiLCJub3RlIjoiZmFrZSJ9.c2lnbmF0dXJlLW5vdC1yZWFs";
const sampleToken = "sample-token-for-unit-tests"; // secret-ok: test value, documented

module.exports = { API_URL, authToken, sampleToken };
