#!/usr/bin/env node

/**
 * Dynamic JSON schema validation for OWASP Threat Dragon v2.x models.
 * Validates against .github/references/schema.json
 * 
 * Usage: node .github/skills/threat-model/validate-threat-model-schema.js [path/to/threat-model-results.json]
 */

const fs = require('fs');
const path = require('path');

const REPO_ROOT = path.resolve(__dirname, '../../..');
const DEFAULT_SCHEMA_PATH = path.join(REPO_ROOT, '.github/references/schema.json');
const DEFAULT_TARGET_PATH = path.join(REPO_ROOT, 'artefacts/threat-model-results.json');

const targetPath = process.argv[2] ? path.resolve(process.argv[2]) : DEFAULT_TARGET_PATH;
const schemaPath = DEFAULT_SCHEMA_PATH;

if (!fs.existsSync(targetPath)) {
    console.error(`Target file not found: ${targetPath}`);
    process.exit(1);
}
if (!fs.existsSync(schemaPath)) {
    console.error(`Schema file not found: ${schemaPath}`);
    process.exit(1);
}

let schema, model;

try {
    schema = JSON.parse(fs.readFileSync(schemaPath, 'utf8'));
    model = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
} catch (err) {
    console.error(`Error reading or parsing files: ${err.message}`);
    process.exit(1);
}

const errors = [];

function validateAgainstSchema(data, schemaNode, currentPath = 'root') {
  if (!schemaNode || typeof schemaNode !== 'object' || data === undefined) return;

  // Nullable support
  if (data === null) {
    if (schemaNode.nullable) return;
    if (schemaNode.type && (Array.isArray(schemaNode.type) ? schemaNode.type.includes('null') : schemaNode.type === 'null')) return;
    errors.push(`Null value not allowed at ${currentPath}`);
    return;
  }

  // Type validation
  if (schemaNode.type) {
    const allowedTypes = Array.isArray(schemaNode.type) ? schemaNode.type : [schemaNode.type];
    const actualTypes = [];

    if (Array.isArray(data)) {
      actualTypes.push('array');
    } else if (typeof data === 'number') {
      actualTypes.push('number');
      if (Number.isInteger(data)) {
        actualTypes.push('integer');
      }
    } else {
      actualTypes.push(typeof data);
    }

    const typeMatch = allowedTypes.some(t => actualTypes.includes(t));
    if (!typeMatch) {
      errors.push(`Type mismatch at ${currentPath}: expected ${allowedTypes.join('|')}, got ${actualTypes.join('/')}`);
      return;
    }
  }

  // Enum validation
  if (schemaNode.enum && !schemaNode.enum.includes(data)) {
    errors.push(`Value mismatch at ${currentPath}: expected one of [${schemaNode.enum.join(', ')}], got ${JSON.stringify(data)}`);
    return;
  }

  // String length constraints
  if (typeof data === 'string') {
    if (typeof schemaNode.minLength === 'number' && data.length < schemaNode.minLength) {
      errors.push(`String too short at ${currentPath}: minLength is ${schemaNode.minLength}, got ${data.length}`);
    }
    if (typeof schemaNode.maxLength === 'number' && data.length > schemaNode.maxLength) {
      errors.push(`String too long at ${currentPath}: maxLength is ${schemaNode.maxLength}, got ${data.length}`);
    }
  }

  // Numeric range constraints
  if (typeof data === 'number') {
    if (typeof schemaNode.minimum === 'number' && data < schemaNode.minimum) {
      errors.push(`Value too small at ${currentPath}: minimum is ${schemaNode.minimum}, got ${data}`);
    }
    if (typeof schemaNode.maximum === 'number' && data > schemaNode.maximum) {
      errors.push(`Value too large at ${currentPath}: maximum is ${schemaNode.maximum}, got ${data}`);
    }
  }

  // Required properties validation (objects)
  if (schemaNode.required && typeof data === 'object' && !Array.isArray(data)) {
    for (const req of schemaNode.required) {
      if (data[req] === undefined) {
        errors.push(`Missing required property at ${currentPath}: '${req}'`);
      }
    }
  }

  // Object properties recursion
  if (schemaNode.properties && typeof data === 'object' && !Array.isArray(data)) {
    for (const [key, val] of Object.entries(data)) {
      if (schemaNode.properties[key] !== undefined && val !== undefined) {
        validateAgainstSchema(val, schemaNode.properties[key], `${currentPath}.${key}`);
      }
    }
  }

  // Array items recursion
  if (schemaNode.items && Array.isArray(data)) {
    data.forEach((item, index) => {
      validateAgainstSchema(item, schemaNode.items, `${currentPath}[${index}]`);
    });
  }
}

// 1. Primary schema validation against schema root
validateAgainstSchema(model, schema);

// 2. Validate threats nested in cell.data.threats against the schema's threat definition dynamically
// (In Threat Dragon v2 models, threats are nested inside cell.data.threats)
const cellThreatsSchema = schema.properties?.detail?.properties?.diagrams?.items?.properties?.cells?.items?.properties?.threats;
if (cellThreatsSchema && Array.isArray(model.detail?.diagrams)) {
  model.detail.diagrams.forEach((diag, dIdx) => {
    const cells = diag.cells || [];
    cells.forEach((cell, cIdx) => {
      if (cell.data && cell.data.threats !== undefined) {
        validateAgainstSchema(cell.data.threats, cellThreatsSchema, `detail.diagrams[${dIdx}].cells[${cIdx}].data.threats`);
      }
    });
  });
}

console.log('='.repeat(60));
console.log(`Threat Model Schema Validation`);
console.log(`Target:    ${path.relative(REPO_ROOT, targetPath)}`);
console.log(`Schema:    ${path.relative(REPO_ROOT, schemaPath)}`);
console.log(`Outcome:   ${errors.length === 0 ? 'PASSED' : 'FAILED'}`);
console.log('='.repeat(60));

if (errors.length > 0) {
  console.log(`\nValidation errors (${errors.length}):`);
  errors.forEach(err => console.log(`- ${err}`));
  process.exit(1);
} else {
  console.log(`\nModel complies with schema. No errors found.`);
  process.exit(0);
}
