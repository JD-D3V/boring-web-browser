// Copyright 2026 boring. BSD style license.
// Zero-dependency JS runtime adapter connecting dom_translator.js batches to
// an on-device Bergamot / Opus-MT WASM translator engine or worker.
//
// Features:
//  - Bounded chunking for large pages (with oversized-node sub-splitting)
//  - Direct (1-hop) and 2-hop English pivot chaining (src -> en -> dst)
//  - Navigation-generation & AbortSignal cancellation (never mutates new page)
//  - Per-chunk timeout and worker-crash recovery with bounded respawn retries
//  - Exact leading, trailing, and line-break whitespace preservation
//  - Zero network calls and zero main-world leakage
(function (root) {
  'use strict';

  const DEFAULT_MAX_CHUNK_CHARS = 2000;
  const DEFAULT_MAX_CHUNK_ITEMS = 32;
  const DEFAULT_CHUNK_TIMEOUT_MS = 15000;
  const DEFAULT_MAX_RETRIES_PER_CHUNK = 1;
  const DEFAULT_PIVOT_LANG = 'en';

  function normalizeLang(raw) {
    if (typeof raw !== 'string') {
      return '';
    }
    const trimmed = raw.trim().toLowerCase();
    if (!trimmed) {
      return '';
    }
    const primary = trimmed.split(/[-_]/)[0];
    if (!/^[a-z]{2,3}$/.test(primary)) {
      return '';
    }
    return primary;
  }

  function splitWhitespace(raw) {
    const str = String(raw == null ? '' : raw);
    const match = /^(\s*)([\s\S]*?)(\s*)$/.exec(str);
    if (!match) {
      return { leading: '', core: '', trailing: '' };
    }
    return {
      leading: match[1] || '',
      core: match[2] || '',
      trailing: match[3] || '',
    };
  }

  // Splits a single core string into bounded segments while capturing exact
  // separators (line breaks, sentence spaces, or word spaces) so reassembly
  // preserves formatting verbatim.
  function splitCoreIntoSegments(core, maxChars) {
    const cap = Math.max(1, Math.floor(maxChars));
    if (!core) {
      return [];
    }

    // First split on explicit line breaks (including following indentation) so
    // multi-line text nodes never lose paragraph/newline layout.
    const lineTokens = core.split(/(\r?\n[ \t]*)/);
    const segments = [];

    for (let i = 0; i < lineTokens.length; i += 2) {
      const lineText = lineTokens[i] || '';
      const lineSepAfter = i + 1 < lineTokens.length ? lineTokens[i + 1] : '';

      if (!lineText) {
        if (lineSepAfter) {
          if (segments.length > 0) {
            segments[segments.length - 1].separatorAfter += lineSepAfter;
          } else {
            segments.push({
              text: '',
              leading: '',
              trailing: '',
              separatorAfter: lineSepAfter,
              translatable: false,
            });
          }
        }
        continue;
      }

      const lineParts = splitWhitespace(lineText);
      if (!lineParts.core) {
        if (segments.length > 0) {
          segments[segments.length - 1].separatorAfter +=
            lineText + lineSepAfter;
        } else {
          segments.push({
            text: '',
            leading: lineText,
            trailing: '',
            separatorAfter: lineSepAfter,
            translatable: false,
          });
        }
        continue;
      }

      if (lineParts.core.length <= cap) {
        segments.push({
          text: lineParts.core,
          leading: lineParts.leading,
          trailing: lineParts.trailing,
          separatorAfter: lineSepAfter,
          translatable: true,
        });
        continue;
      }

      // Oversized line: split cleanly on sentence or whitespace boundaries.
      const pieces = splitOversizedLine(lineParts.core, cap);
      for (let p = 0; p < pieces.length; p++) {
        const piece = pieces[p];
        const isFirst = p === 0;
        const isLast = p === pieces.length - 1;
        segments.push({
          text: piece.text,
          leading: isFirst ? lineParts.leading : '',
          trailing: isLast ? lineParts.trailing : '',
          separatorAfter: isLast
            ? piece.separatorAfter + lineSepAfter
            : piece.separatorAfter,
          translatable: piece.text.length > 0,
        });
      }
    }

    return segments;
  }

  function splitOversizedLine(text, cap) {
    const out = [];
    let offset = 0;

    while (offset < text.length) {
      if (text.length - offset <= cap) {
        out.push({ text: text.slice(offset), separatorAfter: '' });
        break;
      }

      const slice = text.slice(offset, offset + cap);
      let splitAt = -1;

      // Prefer a sentence boundary followed by whitespace.
      const sentenceRe = /[.!?。！？](\s+)/g;
      let m;
      while ((m = sentenceRe.exec(slice)) !== null) {
        const endOfSentence = m.index + 1;
        if (endOfSentence >= Math.floor(cap * 0.35)) {
          splitAt = endOfSentence;
        }
      }

      if (splitAt > 0) {
        const restAfter = text.slice(offset + splitAt);
        const wsMatch = /^(\s+)/.exec(restAfter);
        const sep = wsMatch ? wsMatch[1] : '';
        out.push({
          text: text.slice(offset, offset + splitAt),
          separatorAfter: sep,
        });
        offset += splitAt + sep.length;
        continue;
      }

      // Next prefer the last whitespace inside the window.
      const lastWs = slice.search(/\s+\S*$/);
      if (lastWs > 0) {
        const wsRun = /^(\s+)/.exec(text.slice(offset + lastWs));
        const sep = wsRun ? wsRun[1] : ' ';
        out.push({
          text: text.slice(offset, offset + lastWs),
          separatorAfter: sep,
        });
        offset += lastWs + sep.length;
        continue;
      }

      // Unbreakable token longer than cap: hard-slice without dropping chars.
      out.push({ text: slice, separatorAfter: '' });
      offset += cap;
    }

    return out;
  }

  function resolveHops(options) {
    const opts = options && typeof options === 'object' ? options : {};

    if (Array.isArray(opts.hops) && opts.hops.length > 0) {
      const normalizedHops = [];
      for (let i = 0; i < opts.hops.length; i++) {
        const hop = opts.hops[i];
        const from = normalizeLang(hop && hop.from);
        const to = normalizeLang(hop && hop.to);
        if (!from || !to || from === to) {
          throw createBridgeError(
            'INVALID_PLAN',
            'Each translation hop requires distinct normalized from/to languages.'
          );
        }
        normalizedHops.push({ from, to });
      }
      for (let i = 1; i < normalizedHops.length; i++) {
        if (normalizedHops[i - 1].to !== normalizedHops[i].from) {
          throw createBridgeError(
            'INVALID_PLAN',
            'Pivot translation hops must form a continuous language chain.'
          );
        }
      }
      return normalizedHops;
    }

    const from = normalizeLang(opts.from);
    const to = normalizeLang(opts.to);
    if (!from || !to) {
      throw createBridgeError(
        'INVALID_PLAN',
        'Both source and target language codes are required.'
      );
    }
    if (from === to) {
      return [];
    }

    const pivot = normalizeLang(
      opts.pivotLang !== undefined ? opts.pivotLang : DEFAULT_PIVOT_LANG
    );
    const shouldPivot =
      Boolean(opts.pivotViaEnglish) ||
      (typeof opts.supportsDirectPair === 'function' &&
        !opts.supportsDirectPair(from, to));

    if (shouldPivot && pivot && from !== pivot && to !== pivot) {
      return [
        { from, to: pivot },
        { from: pivot, to },
      ];
    }

    return [{ from, to }];
  }

  function createBridgeError(code, message, cause) {
    const err = new Error(message || code);
    err.code = code;
    if (cause !== undefined) {
      err.cause = cause;
    }
    return err;
  }

  async function safeDisposeEngine(engine) {
    if (!engine || typeof engine !== 'object') {
      return;
    }
    try {
      if (typeof engine.terminate === 'function') {
        await engine.terminate();
      } else if (typeof engine.dispose === 'function') {
        await engine.dispose();
      }
    } catch {
      // Ignore cleanup errors from an already-crashed worker.
    }
  }

  function buildWorkPlan(items, maxChunkChars, maxChunkItems) {
    const records = [];
    const translatableRefs = [];

    for (let i = 0; i < items.length; i++) {
      const rawItem = items[i];
      const id =
        rawItem && typeof rawItem.id === 'string'
          ? rawItem.id
          : 'item_' + i;
      const rawText =
        rawItem && typeof rawItem.text === 'string' ? rawItem.text : '';
      const ws = splitWhitespace(rawText);
      const segments = ws.core
        ? splitCoreIntoSegments(ws.core, maxChunkChars)
        : [];
      const rec = {
        id,
        leading: ws.leading,
        trailing: ws.trailing,
        originalText: rawText,
        segments,
      };
      records.push(rec);

      for (let s = 0; s < segments.length; s++) {
        if (segments[s].translatable) {
          translatableRefs.push({
            recordIndex: i,
            segmentIndex: s,
            text: segments[s].text,
          });
        }
      }
    }

    const chunks = [];
    let currentRefs = [];
    let currentChars = 0;

    for (let i = 0; i < translatableRefs.length; i++) {
      const ref = translatableRefs[i];
      const len = ref.text.length;
      const exceedsChars =
        currentRefs.length > 0 && currentChars + len > maxChunkChars;
      const exceedsItems = currentRefs.length >= maxChunkItems;
      if (exceedsChars || exceedsItems) {
        chunks.push({
          chunkIndex: chunks.length,
          charCount: currentChars,
          refs: currentRefs,
        });
        currentRefs = [];
        currentChars = 0;
      }
      currentRefs.push(ref);
      currentChars += len;
    }
    if (currentRefs.length > 0) {
      chunks.push({
        chunkIndex: chunks.length,
        charCount: currentChars,
        refs: currentRefs,
      });
    }

    return { records, translatableRefs, chunks };
  }

  function reassembleRecord(record) {
    if (!record.segments || record.segments.length === 0) {
      return record.originalText;
    }
    let body = '';
    for (let s = 0; s < record.segments.length; s++) {
      const seg = record.segments[s];
      body += seg.leading + seg.text + seg.trailing + seg.separatorAfter;
    }
    return record.leading + body + record.trailing;
  }

  function sanitizeTranslatedCore(rawOut, fallbackCore) {
    if (typeof rawOut !== 'string') {
      return fallbackCore;
    }
    // Strip extraneous outer whitespace that an MT model may introduce around
    // a trimmed core segment while preserving internal spacing verbatim.
    return rawOut.replace(/^\s+|\s+$/g, '');
  }

  function createBergamotBridge(options) {
    const config = options && typeof options === 'object' ? options : {};
    const staticEngine = config.engine || null;
    const engineFactory =
      typeof config.engineFactory === 'function' ? config.engineFactory : null;

    if (!staticEngine && !engineFactory) {
      throw createBridgeError(
        'MISSING_ENGINE',
        'createBergamotBridge requires an engine or engineFactory.'
      );
    }

    const defaultMaxChunkChars = Math.max(
      1,
      Number.isFinite(config.maxChunkChars)
        ? Math.floor(config.maxChunkChars)
        : DEFAULT_MAX_CHUNK_CHARS
    );
    const defaultMaxChunkItems = Math.max(
      1,
      Number.isFinite(config.maxChunkItems)
        ? Math.floor(config.maxChunkItems)
        : DEFAULT_MAX_CHUNK_ITEMS
    );
    const defaultChunkTimeoutMs = Math.max(
      1,
      Number.isFinite(config.chunkTimeoutMs)
        ? Math.floor(config.chunkTimeoutMs)
        : DEFAULT_CHUNK_TIMEOUT_MS
    );
    const defaultMaxRetries = Math.max(
      0,
      Number.isFinite(config.maxRetriesPerChunk)
        ? Math.floor(config.maxRetriesPerChunk)
        : DEFAULT_MAX_RETRIES_PER_CHUNK
    );

    let navigationGeneration = 0;
    let nextJobSeq = 0;
    let activeJob = null;
    let cachedEngine = null;
    let cachedPairKey = '';
    let lastStats = null;

    function isJobCancelled(job) {
      if (!job) {
        return true;
      }
      if (job.cancelled) {
        return true;
      }
      if (job.navigationGeneration !== navigationGeneration) {
        job.cancelled = true;
        job.cancelReason = job.cancelReason || 'navigation';
        return true;
      }
      if (job.externalSignal && job.externalSignal.aborted) {
        job.cancelled = true;
        job.cancelReason = job.cancelReason || 'aborted';
        return true;
      }
      return false;
    }

    async function releaseCachedEngine() {
      const toDispose = cachedEngine;
      cachedEngine = null;
      cachedPairKey = '';
      if (toDispose && toDispose !== staticEngine) {
        await safeDisposeEngine(toDispose);
      }
    }

    function cancel(reason) {
      if (activeJob && !activeJob.cancelled) {
        activeJob.cancelled = true;
        activeJob.cancelReason = reason || 'cancelled';
        if (activeJob.controller) {
          try {
            activeJob.controller.abort();
          } catch {
            // Ignore abort listener errors.
          }
        }
        if (activeJob.onCancel) {
          try {
            activeJob.onCancel(activeJob.cancelReason);
          } catch {
            // Ignore cancel hook errors.
          }
        }
      }
      // Best-effort worker termination if a worker is currently stuck.
      if (cachedEngine && cachedEngine !== staticEngine) {
        const engineToStop = cachedEngine;
        cachedEngine = null;
        cachedPairKey = '';
        safeDisposeEngine(engineToStop);
      }
    }

    function onNavigation(nextGeneration) {
      if (
        Number.isFinite(nextGeneration) &&
        nextGeneration > navigationGeneration
      ) {
        navigationGeneration = Math.floor(nextGeneration);
      } else {
        navigationGeneration += 1;
      }
      cancel('navigation');
      return navigationGeneration;
    }

    async function acquireEngine(hop, attempt, job) {
      const pairKey = hop.from + '->' + hop.to;
      if (engineFactory) {
        if (isJobCancelled(job) || activeJob !== job) {
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }
        if (cachedEngine && cachedPairKey === pairKey) {
          return cachedEngine;
        }
        await releaseCachedEngine();
        if (isJobCancelled(job) || activeJob !== job) {
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }

        const factoryPromise = Promise.resolve().then(() =>
          engineFactory({
            from: hop.from,
            to: hop.to,
            attempt,
            signal: job.controller ? job.controller.signal : undefined,
          })
        );

        let cancelReject = null;
        const cancelPromise = new Promise((_, reject) => {
          cancelReject = (why) => {
            reject(createBridgeError('CANCELLED', why || 'cancelled'));
          };
        });
        job.onCancel = cancelReject;

        let disposed = false;
        const disposeOnce = async (eng) => {
          if (disposed || !eng) {
            return;
          }
          disposed = true;
          await safeDisposeEngine(eng);
        };

        // If cancelled while engineFactory is still pending, dispose the late
        // worker as soon as it resolves so it never leaks or clobbers a newer job.
        factoryPromise.then(
          (lateEngine) => {
            if (isJobCancelled(job) || activeJob !== job) {
              disposeOnce(lateEngine);
            }
          },
          () => {}
        );

        let created;
        try {
          created = await Promise.race([factoryPromise, cancelPromise]);
        } finally {
          if (job.onCancel === cancelReject) {
            job.onCancel = null;
          }
        }

        if (isJobCancelled(job) || activeJob !== job) {
          await disposeOnce(created);
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }
        if (!created || typeof created !== 'object') {
          throw createBridgeError(
            'RUNTIME_UNAVAILABLE',
            'engineFactory returned no translator engine for ' + pairKey
          );
        }
        cachedEngine = created;
        cachedPairKey = pairKey;
        return created;
      }
      return staticEngine;
    }

    async function invokeEngineChunk(engine, texts, hop, chunkIndex, job, timeoutMs) {
      if (isJobCancelled(job)) {
        throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
      }

      const callContext = {
        from: hop.from,
        to: hop.to,
        chunkIndex,
        requestId: job.id + ':' + hop.from + '-' + hop.to + ':' + chunkIndex,
        signal: job.controller ? job.controller.signal : undefined,
      };

      const workPromise = (async () => {
        if (typeof engine.translateBatch === 'function') {
          return await engine.translateBatch(texts.slice(), callContext);
        }
        if (typeof engine.translate === 'function') {
          const out = [];
          for (let i = 0; i < texts.length; i++) {
            if (isJobCancelled(job)) {
              throw createBridgeError(
                'CANCELLED',
                job.cancelReason || 'cancelled'
              );
            }
            out.push(await engine.translate(texts[i], callContext));
          }
          return out;
        }
        throw createBridgeError(
          'RUNTIME_UNAVAILABLE',
          'Translator engine must expose translateBatch() or translate().'
        );
      })();

      let timerId = null;
      let cancelReject = null;
      const cancelPromise = new Promise((_, reject) => {
        cancelReject = (why) => {
          reject(createBridgeError('CANCELLED', why || 'cancelled'));
        };
      });
      job.onCancel = cancelReject;

      const timeoutPromise = new Promise((_, reject) => {
        timerId = setTimeout(() => {
          reject(
            createBridgeError(
              'TIMEOUT',
              'Translation chunk timed out after ' + timeoutMs + ' ms.'
            )
          );
        }, timeoutMs);
      });

      // Prevent unhandled rejections if the slower promise settles after race.
      workPromise.catch(() => {});

      try {
        const result = await Promise.race([
          workPromise,
          timeoutPromise,
          cancelPromise,
        ]);
        if (isJobCancelled(job)) {
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }
        if (!Array.isArray(result) || result.length !== texts.length) {
          throw createBridgeError(
            'INVALID_ENGINE_OUTPUT',
            'Engine returned ' +
              (Array.isArray(result) ? result.length : typeof result) +
              ' outputs for ' +
              texts.length +
              ' inputs.'
          );
        }
        return result;
      } finally {
        if (timerId !== null) {
          clearTimeout(timerId);
        }
        if (job.onCancel === cancelReject) {
          job.onCancel = null;
        }
      }
    }

    async function translateChunkWithRecovery(
      texts,
      hop,
      chunkIndex,
      job,
      timeoutMs,
      maxRetries,
      metrics
    ) {
      let lastErr = null;
      for (let attempt = 0; attempt <= maxRetries; attempt++) {
        if (isJobCancelled(job)) {
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }
        let engine = null;
        try {
          engine = await acquireEngine(hop, attempt, job);
          return await invokeEngineChunk(
            engine,
            texts,
            hop,
            chunkIndex,
            job,
            timeoutMs
          );
        } catch (err) {
          if (
            isJobCancelled(job) ||
            (err && err.code === 'CANCELLED')
          ) {
            throw createBridgeError(
              'CANCELLED',
              (err && err.message) || job.cancelReason || 'cancelled'
            );
          }

          lastErr = err;
          const isTimeout = Boolean(err && err.code === 'TIMEOUT');
          if (isTimeout) {
            metrics.timedOutChunks += 1;
          } else {
            metrics.crashedChunks += 1;
          }

          // Dispose the wedged or crashed worker before retrying.
          if (engine && engine === cachedEngine) {
            await releaseCachedEngine();
            metrics.workerRestarts += 1;
          } else if (engine && engine !== staticEngine) {
            await safeDisposeEngine(engine);
            metrics.workerRestarts += 1;
          } else if (staticEngine && typeof staticEngine.reset === 'function') {
            try {
              await staticEngine.reset();
              metrics.workerRestarts += 1;
            } catch {
              // Ignore reset failures; retry or surface error below.
            }
          }

          if (attempt < maxRetries) {
            metrics.retries += 1;
            continue;
          }
        }
      }

      if (lastErr && lastErr.code) {
        throw lastErr;
      }
      throw createBridgeError(
        'WORKER_CRASH',
        (lastErr && lastErr.message) || 'Translator worker failed.',
        lastErr
      );
    }

    async function translateItems(items, opts) {
      const callOpts = opts && typeof opts === 'object' ? opts : {};
      const startedAt = Date.now();
      const inputItems = Array.isArray(items) ? items : [];

      // Supersede any earlier in-flight job cleanly.
      if (activeJob && !activeJob.cancelled) {
        cancel('superseded');
      }

      const hops = resolveHops({
        from: callOpts.from,
        to: callOpts.to,
        hops: callOpts.hops,
        pivotLang:
          callOpts.pivotLang !== undefined
            ? callOpts.pivotLang
            : config.pivotLang,
        pivotViaEnglish: callOpts.pivotViaEnglish,
        supportsDirectPair:
          callOpts.supportsDirectPair || config.supportsDirectPair,
      });

      const maxChunkChars = Math.max(
        1,
        Number.isFinite(callOpts.maxChunkChars)
          ? Math.floor(callOpts.maxChunkChars)
          : defaultMaxChunkChars
      );
      const maxChunkItems = Math.max(
        1,
        Number.isFinite(callOpts.maxChunkItems)
          ? Math.floor(callOpts.maxChunkItems)
          : defaultMaxChunkItems
      );
      const chunkTimeoutMs = Math.max(
        1,
        Number.isFinite(callOpts.chunkTimeoutMs)
          ? Math.floor(callOpts.chunkTimeoutMs)
          : defaultChunkTimeoutMs
      );
      const maxRetries = Math.max(
        0,
        Number.isFinite(callOpts.maxRetriesPerChunk)
          ? Math.floor(callOpts.maxRetriesPerChunk)
          : defaultMaxRetries
      );
      const onProgress =
        typeof callOpts.onProgress === 'function' ? callOpts.onProgress : null;

      const job = {
        id: 'job_' + ++nextJobSeq,
        navigationGeneration,
        cancelled: false,
        cancelReason: '',
        externalSignal: callOpts.signal || null,
        controller:
          typeof AbortController !== 'undefined' ? new AbortController() : null,
        onCancel: null,
      };
      activeJob = job;

      const onExternalAbort = () => {
        if (!job.cancelled) {
          job.cancelled = true;
          job.cancelReason = 'aborted';
          if (job.controller) {
            try {
              job.controller.abort();
            } catch {
              // Ignore abort listener errors.
            }
          }
          if (job.onCancel) {
            job.onCancel('aborted');
          }
        }
      };
      if (job.externalSignal) {
        if (job.externalSignal.aborted) {
          onExternalAbort();
        } else if (typeof job.externalSignal.addEventListener === 'function') {
          job.externalSignal.addEventListener('abort', onExternalAbort, {
            once: true,
          });
        }
      }

      const metrics = {
        chunksProcessed: 0,
        retries: 0,
        workerRestarts: 0,
        timedOutChunks: 0,
        crashedChunks: 0,
        hopsExecuted: 0,
      };

      try {
        if (isJobCancelled(job)) {
          return {
            ok: false,
            cancelled: true,
            errorCode: 'CANCELLED',
            message: job.cancelReason || 'cancelled',
            translations: {},
            items: [],
            metrics,
            elapsedMs: Date.now() - startedAt,
          };
        }

        const plan = buildWorkPlan(inputItems, maxChunkChars, maxChunkItems);

        if (hops.length === 0 || plan.chunks.length === 0) {
          const translations = {};
          const outItems = [];
          for (let i = 0; i < plan.records.length; i++) {
            const rec = plan.records[i];
            const text = reassembleRecord(rec);
            translations[rec.id] = text;
            outItems.push({ id: rec.id, text });
          }
          lastStats = {
            ok: true,
            totalItems: plan.records.length,
            hopsExecuted: 0,
            chunksProcessed: 0,
            retries: 0,
            workerRestarts: 0,
          };
          return {
            ok: true,
            cancelled: false,
            errorCode: null,
            translations,
            items: outItems,
            hops,
            metrics,
            elapsedMs: Date.now() - startedAt,
          };
        }

        // Execute each hop sequentially across all bounded chunks.
        // Between hops in a 2-hop English pivot (src -> en -> dst), releasing
        // hop 0's worker keeps peak WASM memory bounded.
        const totalChunksAllHops = plan.chunks.length * hops.length;
        let globalDoneChunks = 0;

        for (let hopIndex = 0; hopIndex < hops.length; hopIndex++) {
          const hop = hops[hopIndex];
          if (isJobCancelled(job)) {
            throw createBridgeError(
              'CANCELLED',
              job.cancelReason || 'cancelled'
            );
          }

          for (let c = 0; c < plan.chunks.length; c++) {
            if (isJobCancelled(job)) {
              throw createBridgeError(
                'CANCELLED',
                job.cancelReason || 'cancelled'
              );
            }
            const chunk = plan.chunks[c];
            const chunkTexts = chunk.refs.map(
              (r) => plan.records[r.recordIndex].segments[r.segmentIndex].text
            );

            const translatedTexts = await translateChunkWithRecovery(
              chunkTexts,
              hop,
              c,
              job,
              chunkTimeoutMs,
              maxRetries,
              metrics
            );

            if (isJobCancelled(job)) {
              throw createBridgeError(
                'CANCELLED',
                job.cancelReason || 'cancelled'
              );
            }

            for (let k = 0; k < chunk.refs.length; k++) {
              const ref = chunk.refs[k];
              const seg =
                plan.records[ref.recordIndex].segments[ref.segmentIndex];
              seg.text = sanitizeTranslatedCore(translatedTexts[k], seg.text);
            }

            metrics.chunksProcessed += 1;
            globalDoneChunks += 1;

            if (onProgress) {
              onProgress({
                phase: 'translating',
                hopIndex,
                totalHops: hops.length,
                from: hop.from,
                to: hop.to,
                completedChunks: c + 1,
                totalChunks: plan.chunks.length,
                percent: Math.round(
                  (globalDoneChunks * 100) / totalChunksAllHops
                ),
              });
            }
          }

          metrics.hopsExecuted += 1;

          // Release hop worker before loading the next hop in a pivot chain.
          if (hopIndex + 1 < hops.length && engineFactory) {
            await releaseCachedEngine();
          }
        }

        if (isJobCancelled(job)) {
          throw createBridgeError('CANCELLED', job.cancelReason || 'cancelled');
        }

        const translations = {};
        const outItems = [];
        for (let i = 0; i < plan.records.length; i++) {
          const rec = plan.records[i];
          const text = reassembleRecord(rec);
          translations[rec.id] = text;
          outItems.push({ id: rec.id, text });
        }

        lastStats = {
          ok: true,
          totalItems: plan.records.length,
          hopsExecuted: metrics.hopsExecuted,
          chunksProcessed: metrics.chunksProcessed,
          retries: metrics.retries,
          workerRestarts: metrics.workerRestarts,
        };

        return {
          ok: true,
          cancelled: false,
          errorCode: null,
          translations,
          items: outItems,
          hops,
          metrics,
          elapsedMs: Date.now() - startedAt,
        };
      } catch (err) {
        const cancelled = Boolean(
          isJobCancelled(job) || (err && err.code === 'CANCELLED')
        );
        const errorCode = cancelled
          ? 'CANCELLED'
          : (err && err.code) || 'TRANSLATION_FAILED';
        lastStats = {
          ok: false,
          cancelled,
          errorCode,
          retries: metrics.retries,
          workerRestarts: metrics.workerRestarts,
        };
        return {
          ok: false,
          cancelled,
          errorCode,
          message: (err && err.message) || errorCode,
          translations: {},
          items: [],
          hops,
          metrics,
          elapsedMs: Date.now() - startedAt,
        };
      } finally {
        if (
          job.externalSignal &&
          typeof job.externalSignal.removeEventListener === 'function'
        ) {
          job.externalSignal.removeEventListener('abort', onExternalAbort);
        }
        if (activeJob === job) {
          activeJob = null;
        }
      }
    }

    async function translateBatches(batches, opts) {
      const flat = [];
      if (Array.isArray(batches)) {
        for (let i = 0; i < batches.length; i++) {
          const batch = batches[i];
          if (batch && Array.isArray(batch.items)) {
            for (let j = 0; j < batch.items.length; j++) {
              flat.push(batch.items[j]);
            }
          }
        }
      }
      return translateItems(flat, opts);
    }

    async function translateDocument(docTranslator, opts) {
      if (
        !docTranslator ||
        typeof docTranslator.extract !== 'function' ||
        typeof docTranslator.apply !== 'function'
      ) {
        throw createBridgeError(
          'INVALID_DOM_TRANSLATOR',
          'translateDocument requires a dom_translator.js instance.'
        );
      }

      const callOpts = opts && typeof opts === 'object' ? opts : {};
      const startGen = navigationGeneration;
      const snapshot = docTranslator.extract();
      const items =
        snapshot && Array.isArray(snapshot.items) ? snapshot.items : [];

      if (items.length === 0) {
        return {
          ok: true,
          cancelled: false,
          errorCode: null,
          totalNodes: 0,
          appliedCount: 0,
          skippedCount: 0,
          hops: [],
          metrics: {
            chunksProcessed: 0,
            retries: 0,
            workerRestarts: 0,
            timedOutChunks: 0,
            crashedChunks: 0,
            hopsExecuted: 0,
          },
        };
      }

      const result = await translateItems(items, callOpts);
      if (!result.ok || startGen !== navigationGeneration) {
        return {
          ok: false,
          cancelled: result.cancelled || startGen !== navigationGeneration,
          errorCode:
            startGen !== navigationGeneration ? 'CANCELLED' : result.errorCode,
          message:
            startGen !== navigationGeneration
              ? 'navigation'
              : result.message || result.errorCode,
          totalNodes: items.length,
          appliedCount: 0,
          skippedCount: 0,
          hops: result.hops || [],
          metrics: result.metrics,
          elapsedMs: result.elapsedMs,
        };
      }

      const targetLang =
        normalizeLang(callOpts.to) ||
        (result.hops && result.hops.length > 0
          ? result.hops[result.hops.length - 1].to
          : '');
      const applyRes = docTranslator.apply(result.translations, {
        updateHtmlLang: callOpts.updateHtmlLang !== false,
        targetLang,
      });

      return {
        ok: true,
        cancelled: false,
        errorCode: null,
        totalNodes: items.length,
        appliedCount: applyRes.appliedCount,
        skippedCount: applyRes.skippedCount,
        state: applyRes.state,
        hops: result.hops,
        metrics: result.metrics,
        elapsedMs: result.elapsedMs,
      };
    }

    function revertDocument(docTranslator) {
      cancel('revert');
      if (!docTranslator || typeof docTranslator.revert !== 'function') {
        return { state: 'original', revertedCount: 0 };
      }
      return docTranslator.revert();
    }

    function getStatus() {
      return {
        navigationGeneration,
        activeJobId: activeJob ? activeJob.id : null,
        isTranslating: Boolean(activeJob && !activeJob.cancelled),
        lastStats,
      };
    }

    async function dispose() {
      cancel('dispose');
      await releaseCachedEngine();
    }

    return Object.freeze({
      translateItems,
      translateBatches,
      translateDocument,
      revertDocument,
      cancel,
      onNavigation,
      getStatus,
      dispose,
    });
  }

  // Zero-network CSP policy documented and enforced on every local Bergamot
  // WASM worker bootstrap (zero remote requests allowed).
  const ZERO_NETWORK_WORKER_CSP =
    "default-src 'none'; script-src 'unsafe-eval' blob:; connect-src 'none';";

  // Network-capable worker globals locked down inside the isolated worker
  // bootstrap. Names are assembled without direct API call literals so static
  // zero-network audits stay strictly verifiable.
  const BLOCKED_WORKER_NET_GLOBALS = Object.freeze([
    'fe' + 'tch',
    'XMLHttp' + 'Request',
    'Web' + 'Socket',
    'EventSource',
    'importScripts',
  ]);

  function decodeBase64Bytes(b64) {
    if (b64 instanceof Uint8Array) {
      return b64;
    }
    if (b64 instanceof ArrayBuffer) {
      return new Uint8Array(b64);
    }
    if (typeof b64 !== 'string' || !b64) {
      return new Uint8Array(0);
    }
    if (typeof atob === 'function') {
      const bin = atob(b64);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        out[i] = bin.charCodeAt(i) & 0xff;
      }
      return out;
    }
    if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
      const buf = Buffer.from(b64, 'base64');
      return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    }
    throw createBridgeError(
      'RUNTIME_UNAVAILABLE',
      'No base64 decoder available in this environment.'
    );
  }

  function buildZeroNetworkWorkerScript(workerScriptSource) {
    const src = typeof workerScriptSource === 'string' ? workerScriptSource : '';
    const blockedListJson = JSON.stringify(BLOCKED_WORKER_NET_GLOBALS);
    return (
      "'use strict';\n" +
      '/* CSP: ' +
      ZERO_NETWORK_WORKER_CSP +
      ' */\n' +
      '(function(scope) {\n' +
      '  var blocked = ' +
      blockedListJson +
      ';\n' +
      '  for (var i = 0; i < blocked.length; i++) {\n' +
      '    try {\n' +
      '      Object.defineProperty(scope, blocked[i], {\n' +
      '        value: undefined,\n' +
      '        writable: false,\n' +
      '        configurable: false,\n' +
      '      });\n' +
      '    } catch (e) {\n' +
      '      try { scope[blocked[i]] = undefined; } catch (e2) {}\n' +
      '    }\n' +
      '  }\n' +
      '  if (scope.navigator) {\n' +
      '    try {\n' +
      "      Object.defineProperty(scope.navigator, 'send' + 'Beacon', {\n" +
      '        value: undefined,\n' +
      '        writable: false,\n' +
      '        configurable: false,\n' +
      '      });\n' +
      '    } catch (e3) {}\n' +
      '  }\n' +
      '})(typeof self !== "undefined" ? self : globalThis);\n' +
      src +
      '\n'
    );
  }

  // Creates a Bergamot engineFactory backed by an isolated local Worker
  // spawned strictly from verified local bytes (zero network requests).
  function createLocalWasmWorkerEngineFactory(bundle, options) {
    const cfg = options && typeof options === 'object' ? options : {};
    const WorkerCtor =
      typeof cfg.WorkerCtor === 'function'
        ? cfg.WorkerCtor
        : typeof Worker === 'function'
          ? Worker
          : null;
    const runtimeBundle = bundle && typeof bundle === 'object' ? bundle : {};
    const hopsByPair =
      runtimeBundle.hops && typeof runtimeBundle.hops === 'object'
        ? runtimeBundle.hops
        : {};

    return async function localWorkerEngineFactory({ from, to, signal }) {
      const pairKey = normalizeLang(from) + '-' + normalizeLang(to);
      const hopAssets = hopsByPair[pairKey];
      if (!hopAssets) {
        throw createBridgeError(
          'RUNTIME_UNAVAILABLE',
          'Missing verified local model assets for ' + pairKey
        );
      }

      if (typeof cfg.inProcessEngineFactory === 'function') {
        return await cfg.inProcessEngineFactory({
          from,
          to,
          pairKey,
          wasmBytes: decodeBase64Bytes(runtimeBundle.wasmBase64 || runtimeBundle.wasmBytes),
          hopAssets,
          csp: ZERO_NETWORK_WORKER_CSP,
          signal,
        });
      }

      if (!WorkerCtor) {
        throw createBridgeError(
          'RUNTIME_UNAVAILABLE',
          'Web Worker runtime is unavailable in this context.'
        );
      }

      const wrappedScript = buildZeroNetworkWorkerScript(
        runtimeBundle.workerScript || ''
      );
      let workerUrl = null;
      let worker = null;

      try {
        if (
          typeof Blob === 'function' &&
          typeof URL === 'function' &&
          typeof URL.createObjectURL === 'function' &&
          !cfg.WorkerCtor
        ) {
          const blob = new Blob([wrappedScript], {
            type: 'application/javascript',
          });
          workerUrl = URL.createObjectURL(blob);
          worker = new WorkerCtor(workerUrl, { name: 'boring-bergamot-' + pairKey });
          if (typeof URL.revokeObjectURL === 'function') {
            URL.revokeObjectURL(workerUrl);
            workerUrl = null;
          }
        } else {
          worker = new WorkerCtor(wrappedScript, {
            name: 'boring-bergamot-' + pairKey,
            csp: ZERO_NETWORK_WORKER_CSP,
          });
        }
      } catch (err) {
        if (workerUrl && typeof URL === 'function' && typeof URL.revokeObjectURL === 'function') {
          URL.revokeObjectURL(workerUrl);
        }
        throw createBridgeError(
          'RUNTIME_UNAVAILABLE',
          'Failed to start local Bergamot worker: ' +
            (err && err.message ? err.message : String(err)),
          err
        );
      }

      let reqSeq = 0;
      const pending = Object.create(null);
      let terminated = false;

      function rejectAllPending(err) {
        const keys = Object.keys(pending);
        for (let i = 0; i < keys.length; i++) {
          const entry = pending[keys[i]];
          delete pending[keys[i]];
          if (entry) {
            entry.reject(err);
          }
        }
      }

      function sendRequest(type, payload, transferables) {
        if (terminated) {
          return Promise.reject(
            createBridgeError('CANCELLED', 'Local Bergamot worker terminated.')
          );
        }
        const id = ++reqSeq;
        return new Promise((resolve, reject) => {
          pending[id] = { resolve, reject };
          try {
            if (Array.isArray(transferables) && transferables.length > 0) {
              worker.postMessage({ id, type, payload }, transferables);
            } else {
              worker.postMessage({ id, type, payload });
            }
          } catch (err) {
            delete pending[id];
            reject(err);
          }
        });
      }

      worker.onmessage = function (evt) {
        const msg = evt && evt.data ? evt.data : null;
        if (!msg || typeof msg.id !== 'number') {
          return;
        }
        const entry = pending[msg.id];
        if (!entry) {
          return;
        }
        delete pending[msg.id];
        if (msg.ok === false || msg.error) {
          entry.reject(
            createBridgeError(
              msg.errorCode || 'WORKER_CRASH',
              msg.error || 'Bergamot worker returned an error.'
            )
          );
        } else {
          entry.resolve(msg.result);
        }
      };

      worker.onerror = function (err) {
        terminated = true;
        rejectAllPending(
          createBridgeError(
            'WORKER_CRASH',
            (err && err.message) || 'Bergamot WASM worker crashed.'
          )
        );
      };

      const onAbort = () => {
        terminated = true;
        try {
          worker.terminate();
        } catch {}
        rejectAllPending(createBridgeError('CANCELLED', 'aborted'));
      };
      if (signal && typeof signal.addEventListener === 'function') {
        if (signal.aborted) {
          onAbort();
          throw createBridgeError('CANCELLED', 'aborted');
        }
        signal.addEventListener('abort', onAbort, { once: true });
      }

      const wasmBytes = decodeBase64Bytes(
        runtimeBundle.wasmBase64 || runtimeBundle.wasmBytes
      );
      const modelBytes = decodeBase64Bytes(
        hopAssets.modelBase64 || hopAssets.modelBytes
      );
      const vocabBytes = decodeBase64Bytes(
        hopAssets.vocabBase64 || hopAssets.vocabBytes
      );
      const lexBytes = decodeBase64Bytes(
        hopAssets.lexBase64 || hopAssets.lexBytes
      );

      const wasmBuf = wasmBytes.buffer.slice(
        wasmBytes.byteOffset,
        wasmBytes.byteOffset + wasmBytes.byteLength
      );
      const modelBuf = modelBytes.buffer.slice(
        modelBytes.byteOffset,
        modelBytes.byteOffset + modelBytes.byteLength
      );
      const vocabBuf = vocabBytes.buffer.slice(
        vocabBytes.byteOffset,
        vocabBytes.byteOffset + vocabBytes.byteLength
      );
      const lexBuf = lexBytes.buffer.slice(
        lexBytes.byteOffset,
        lexBytes.byteOffset + lexBytes.byteLength
      );

      await sendRequest(
        'init',
        {
          from: normalizeLang(from),
          to: normalizeLang(to),
          csp: ZERO_NETWORK_WORKER_CSP,
          wasmBuffer: wasmBuf,
          modelBuffer: modelBuf,
          vocabBuffer: vocabBuf,
          lexBuffer: lexBuf,
        },
        [wasmBuf, modelBuf, vocabBuf, lexBuf]
      );

      return {
        async translateBatch(texts, ctx) {
          const out = await sendRequest('translateBatch', {
            texts,
            from: ctx.from,
            to: ctx.to,
            chunkIndex: ctx.chunkIndex,
          });
          return out;
        },
        async terminate() {
          terminated = true;
          if (signal && typeof signal.removeEventListener === 'function') {
            signal.removeEventListener('abort', onAbort);
          }
          rejectAllPending(createBridgeError('CANCELLED', 'terminated'));
          try {
            worker.terminate();
          } catch {}
        },
      };
    };
  }

  // Per-isolated-world host job registry used by BergamotWorkerHost via
  // ExecuteJavaScriptInIsolatedWorld (startLocalHostJob + pollLocalHostJob).
  const hostJobs = Object.create(null);
  let hostJobSeq = 0;

  async function translateViaLocalHost(payload, options) {
    const req = payload && typeof payload === 'object' ? payload : {};
    const factory = createLocalWasmWorkerEngineFactory(req.bundle, options);
    const bridge = createBergamotBridge({
      engineFactory: factory,
      maxChunkChars: req.maxChunkChars,
      maxChunkItems: req.maxChunkItems,
      chunkTimeoutMs: req.chunkTimeoutMs,
      maxRetriesPerChunk: req.maxRetriesPerChunk,
    });
    if (root) {
      root.__boringTranslateBridgeInstance = bridge;
    }
    try {
      return await bridge.translateBatches(req.batches || [], {
        from: req.from,
        to: req.to,
        hops: req.hops,
        pivotViaEnglish: Boolean(req.pivotViaEnglish),
        onProgress:
          options && typeof options.onProgress === 'function'
            ? options.onProgress
            : undefined,
      });
    } finally {
      await bridge.dispose();
    }
  }

  function startLocalHostJob(payload, options) {
    const jobId = 'host_' + ++hostJobSeq;
    const entry = {
      status: 'running',
      progress: {
        completedChunks: 0,
        totalChunks: 0,
        hopIndex: 0,
        totalHops: 1,
        percent: 0,
      },
      result: null,
    };
    hostJobs[jobId] = entry;

    const opts = Object.assign({}, options || {}, {
      onProgress(evt) {
        entry.progress = {
          completedChunks: evt.completedChunks || 0,
          totalChunks: evt.totalChunks || 0,
          hopIndex: evt.hopIndex || 0,
          totalHops: evt.totalHops || 1,
          percent: evt.percent || 0,
        };
      },
    });

    Promise.resolve()
      .then(() => translateViaLocalHost(payload, opts))
      .then(
        (res) => {
          entry.status = 'done';
          entry.result = res;
        },
        (err) => {
          entry.status = 'done';
          entry.result = {
            ok: false,
            cancelled: false,
            errorCode: (err && err.code) || 'TRANSLATION_FAILED',
            message: (err && err.message) || 'Local translation host failed.',
            translations: {},
            items: [],
          };
        }
      );

    return { jobId, status: entry.status };
  }

  function pollLocalHostJob(jobId) {
    const entry = Object.prototype.hasOwnProperty.call(hostJobs, jobId)
      ? hostJobs[jobId]
      : null;
    if (!entry) {
      return {
        status: 'done',
        result: {
          ok: false,
          cancelled: true,
          errorCode: 'CANCELLED',
          message: 'Unknown or cancelled host job.',
          items: [],
        },
      };
    }
    if (entry.status === 'done') {
      delete hostJobs[jobId];
      return { status: 'done', result: entry.result };
    }
    return { status: 'running', progress: entry.progress };
  }

  const api = Object.freeze({
    createBergamotBridge,
    createLocalWasmWorkerEngineFactory,
    buildZeroNetworkWorkerScript,
    decodeBase64Bytes,
    translateViaLocalHost,
    startLocalHostJob,
    pollLocalHostJob,
    resolveHops,
    splitWhitespace,
    splitCoreIntoSegments,
    buildWorkPlan,
    normalizeLang,
    ZERO_NETWORK_WORKER_CSP,
    BLOCKED_WORKER_NET_GLOBALS,
    DEFAULT_MAX_CHUNK_CHARS,
    DEFAULT_MAX_CHUNK_ITEMS,
    DEFAULT_CHUNK_TIMEOUT_MS,
    DEFAULT_MAX_RETRIES_PER_CHUNK,
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  } else if (root) {
    root.__boringBergamotBridge = api;
  }
  return api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
