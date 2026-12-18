-- Analyst routing never changes a case outcome or investigation eligibility.
ALTER TABLE risk_cases ADD COLUMN review_routing jsonb;
