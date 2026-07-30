(function initializeLLMGuardSecurity(global) {
  'use strict';

  const markdownSanitizeConfig = Object.freeze({
    USE_PROFILES: Object.freeze({html: true}),
    FORBID_TAGS: Object.freeze([
      'script', 'style', 'iframe', 'object', 'embed', 'form', 'input',
      'textarea', 'select', 'option', 'meta', 'link', 'base',
    ]),
    FORBID_ATTR: Object.freeze(['style', 'srcdoc']),
    ALLOWED_URI_REGEXP: /^(?:(?:https?|mailto):|[#/]|\.{1,2}\/)/i,
  });

  function renderSafeMarkdown(markedAPI, purifier, content) {
    const rendered = markedAPI.parse(String(content || ''));
    return purifier.sanitize(rendered, markdownSanitizeConfig);
  }

  global.LLMGuardSecurity = Object.freeze({
    renderSafeMarkdown,
  });
}(window));
