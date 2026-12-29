// Only the keywords used by the published Core and message definitions.
import { encode } from './bytes.mjs';

export function shapeReader(definitions, check = () => {}) {
  function shape(schema, value) {
    if (schema.$ref) {
      const name = schema.$ref.split('/').at(-1);
      if (!shape(definitions[name], value)) return false;
      check(name, value);
      return true;
    }
    if (Object.hasOwn(schema, 'const')) return value === schema.const;
    if (schema.enum) return schema.enum.includes(value);
    if (schema.anyOf) return schema.anyOf.some((option) => shape(option, value));
    switch (schema.type) {
      case 'null': return value === null;
      case 'boolean': return typeof value === 'boolean';
      case 'object': {
        if (value === null || typeof value !== 'object' || Array.isArray(value)) return false;
        const fields = schema.properties ?? {};
        if (schema.required?.some((k) => !Object.hasOwn(value, k))) return false;
        return Object.entries(value).every(([k, item]) => {
          const rule = Object.hasOwn(fields, k) ? fields[k] : schema.additionalProperties;
          return typeof rule === 'object' ? shape(rule, item) : rule !== false;
        });
      }
      case 'array':
        return (
          Array.isArray(value) && value.length >= schema.minItems && value.length <= schema.maxItems &&
          value.every((v) => shape(schema.items, v)) &&
          (!schema.uniqueItems || new Set(value.map((v) => encode(v).toString('utf8'))).size === value.length)
        );
      case 'string': {
        if (typeof value !== 'string') return false;
        const length = [...value].length;
        return length >= (schema.minLength ?? 0) && length <= (schema.maxLength ?? Infinity) &&
          (!schema.pattern || new RegExp(schema.pattern).test(value));
      }
      case 'integer':
        return Number.isSafeInteger(value) && value >= schema.minimum && value <= schema.maximum;
      default:
        throw Error('Unexpected schema');
    }
  }
  return shape;
}
