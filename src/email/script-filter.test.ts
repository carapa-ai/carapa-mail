// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { describe, expect, test } from 'bun:test';
import { allowedScriptsPattern, describeScripts, detectForeignScript } from './script-filter.js';

const latin = allowedScriptsPattern(['Latin'])!;

describe('foreign script filter', () => {
  test('flags Japanese mail, including a Japanese subject over an English footer', () => {
    const hit = detectForeignScript('ご注文内容のご一報を申し上げます', 'お客様のご注文について確認が必要です。こちらからご確認ください。', latin, 0.3);
    expect(hit).not.toBeNull();
    expect(hit!.scripts).toEqual(expect.arrayContaining(['Hiragana', 'Han']));
    expect(describeScripts(hit!.scripts)).toContain('Japanese');

    const footer = 'To unsubscribe from this list click the link below. Copyright all rights reserved. '.repeat(5);
    expect(detectForeignScript('受理完了のお知らせをお届けします', footer, latin, 0.3)).not.toBeNull();
  });

  test('flags Chinese, Korean and Cyrillic mail', () => {
    expect(detectForeignScript('您的账户已被暂停', '请立即点击链接验证您的账户信息', latin, 0.3)!.scripts[0]).toBe('Han');
    expect(detectForeignScript('계정 확인이 필요합니다', '아래 링크를 클릭하세요', latin, 0.3)!.scripts[0]).toBe('Hangul');
    expect(detectForeignScript('Ваш заказ отправлен', 'Спасибо за покупку в нашем магазине', latin, 0.3)!.scripts[0]).toBe('Cyrillic');
  });

  test('passes English, German and Romanian mail, including diacritics', () => {
    expect(detectForeignScript('Meeting tomorrow', 'Hi Alin, see you at 10.', latin, 0.3)).toBeNull();
    expect(detectForeignScript('Bestätigung Ihrer Bestellung', 'Größe, Straße, Übergabe — vielen Dank.', latin, 0.3)).toBeNull();
    expect(detectForeignScript('Factură emisă', 'Vă mulțumim, găsiți atașată factura în această săptămână.', latin, 0.3)).toBeNull();
  });

  test('ignores a stray foreign name, URLs and punctuation', () => {
    const body = 'Thanks for the call today, I will send the contract tomorrow. Best regards, Wang Wei 王伟 https://例え.jp/パス';
    expect(detectForeignScript('Contract', body, latin, 0.3)).toBeNull();
    expect(detectForeignScript('Re: 「Hello」 — 2026', '', latin, 0.3)).toBeNull();
  });

  test('respects extra allowed scripts and rejects unknown names', () => {
    const latinCyrillic = allowedScriptsPattern(['Latin', 'Cyrillic'])!;
    expect(detectForeignScript('Ваш заказ отправлен', 'Спасибо за покупку', latinCyrillic, 0.3)).toBeNull();
    expect(allowedScriptsPattern([])).toBeNull();
    expect(() => allowedScriptsPattern(['Klingon'])).toThrow();
  });
});
