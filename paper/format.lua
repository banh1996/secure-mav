-- Pandoc Lua Filter for Clean Markdown -> Dual IEEE HTML & Native IEEEtran LaTeX
-- Keeps paper.md in clean CommonMark/GFM while generating submission-ready IEEEtran LaTeX:
--   * Native \cite{...} (never corrupting array brackets inside \texttt{...})
--   * Readable tabularx wrapping tables for prose-rich tables and clean tabular for numeric tables
--   * Table footnotes attached inside \begin{table*}[!t] ... \end{table*}
--   * Pure 7-bit ASCII math symbols and IEEE non-breaking spaces (Fig.~1, Table~I, Section~VII)

local num_to_bibkey = {
  [1]  = "yaacoub2020security",
  [2]  = "javaid2012cyber",
  [3]  = "meier2015mavlink",
  [4]  = "koubaa2019micro",
  [5]  = "mavlink_serialization",
  [6]  = "mavlink_signing",
  [7]  = "nist_fips180_4",
  [8]  = "rfc2104",
  [9]  = "rfc9420_mls",
  [10] = "rfc9750_mls_arch",
  [11] = "dietz2023swarm",
  [12] = "espressif_espnow",
  [13] = "nist_fips203",
  [14] = "nist_fips204",
  [15] = "hashimoto2025cosmos",
  [16] = "halderman2009lest",
  [17] = "espressif_esp32_trm",
  [18] = "bernstein2008chacha",
  [19] = "bernstein2005poly1305",
  [20] = "rfc8439",
  [21] = "daemen2002design",
  [22] = "nist_fips197",
  [23] = "mcgrew2004gcm",
  [24] = "nist_sp800_38d",
  [25] = "bernstein2012ed25519",
  [26] = "rfc8032",
  [27] = "bernstein2006curve25519",
  [28] = "rfc7748",
  [29] = "rfc5869",
  [30] = "chow2002white",
  [31] = "ishai2003private",
  [32] = "allouch2019securing",
  [33] = "ieee8021ae_macsec",
  [34] = "macenski2022robot",
  [35] = "weidner2021dcgka",
  [36] = "alwen2022cocoa",
  [37] = "alwen2023freek",
  [38] = "kohbrok2025dmls",
  [39] = "wallez2023treesync",
  [40] = "chevalier2024quarantined",
  [41] = "hale2025apq",
  [42] = "soler2026mls",
  [43] = "rochford2026uas",
  [44] = "xue2026hide",
  [45] = "schwabe2020kemtls",
  [46] = "espressif_pqc",
  [47] = "blanco2026pqc",
  [48] = "dolevyau1983security",
  [49] = "bos2016differential",
  [50] = "rfc6479",
  [51] = "espressif_memory",
  [52] = "rivest1998chaffing",
  [53] = "espressif_rng",
  [54] = "joux2006authentication",
  [55] = "bernstein2005cache",
  [56] = "grover1996fast",
  [57] = "zelenka2025beekem",
  [58] = "shapiro2011crdt",
  [59] = "lamport1978time",
  [60] = "rfc9180_hpke",
}

local unnumbered_titles = {
  ["data and code availability"] = true,
  ["acknowledgment"] = true,
  ["references"] = true,
}

local function stringify_trim(el)
  local s = pandoc.utils.stringify(el)
  return s:gsub("^%s+", ""):gsub("%s+$", "")
end

-- Extract balanced \texttt{...} spans so numeric array subscripts like uint8_t[32]
-- are never converted into \cite{...}, and allow clean line wrapping in long inline code.
local function mask_texttt_spans(tex)
  local saved = {}
  local out = {}
  local pos = 1
  local len = #tex
  while pos <= len do
    local s, e = tex:find("\\texttt{", pos, true)
    if not s then
      table.insert(out, tex:sub(pos))
      break
    end
    table.insert(out, tex:sub(pos, s - 1))
    local depth = 1
    local cur = e + 1
    while cur <= len and depth > 0 do
      local ch = tex:sub(cur, cur)
      if ch == "\\" and cur + 1 <= len then
        cur = cur + 2
      elseif ch == "{" then
        depth = depth + 1
        cur = cur + 1
      elseif ch == "}" then
        depth = depth - 1
        cur = cur + 1
      else
        cur = cur + 1
      end
    end
    local span = tex:sub(s, cur - 1)
    -- Allow line breaks at spaces inside long code spans so narrow IEEE columns do not overflow
    if #span > 24 then
      span = span:gsub("\\ ", " ")
    end
    -- Unescape Pandoc's {[}d{]} inside code spans back to clean [d]
    span = span:gsub("{%[}", "["):gsub("{%]}", "]")
    table.insert(saved, span)
    table.insert(out, "@@TTMASK" .. tostring(#saved) .. "@@")
    pos = cur
  end
  return table.concat(out), saved
end

local function unmask_texttt_spans(tex, saved)
  return (tex:gsub("@@TTMASK(%d+)@@", function(idx)
    return saved[tonumber(idx)] or ""
  end))
end

-- Convert IEEE numeric citations in LaTeX prose (e.g. "{[}1{]}, {[}2{]}" or "{[}10{]}--{[}12{]}") to \cite{k1,k2}
local function convert_numeric_cites_in_tex(tex)
  local masked, saved = mask_texttt_spans(tex)

  -- Unescape Pandoc's {[}d+{]} back to [d+] for numeric citations outside \texttt
  masked = masked:gsub("{%[}(%d+){%]}", "[%1]")

  -- 1. Expand ranges like [10]--[12] or [10]–[12] into [10], [11], [12]
  masked = masked:gsub("%[(%d+)%]%-%-?%[(%d+)%]", function(a_str, b_str)
    local a, b = tonumber(a_str), tonumber(b_str)
    if a and b and a <= b and b <= 65 and (b - a) <= 15 then
      local parts = {}
      for k = a, b do
        table.insert(parts, "[" .. tostring(k) .. "]")
      end
      return table.concat(parts, ", ")
    end
    return "[" .. a_str .. "]--[" .. b_str .. "]"
  end)
  masked = masked:gsub("%[(%d+)%]–%[(%d+)%]", function(a_str, b_str)
    local a, b = tonumber(a_str), tonumber(b_str)
    if a and b and a <= b and b <= 65 and (b - a) <= 15 then
      local parts = {}
      for k = a, b do
        table.insert(parts, "[" .. tostring(k) .. "]")
      end
      return table.concat(parts, ", ")
    end
    return "[" .. a_str .. "]--[" .. b_str .. "]"
  end)

  -- 2. Collapse consecutive "[n1], [n2], ..." sequences into \cite{key1,key2,...}
  local pos = 1
  local out = {}
  local len = #masked
  while pos <= len do
    local s, e, first_num = masked:find("%[(%d+)%]", pos)
    if not s then
      table.insert(out, masked:sub(pos))
      break
    end
    local n1 = tonumber(first_num)
    if n1 and num_to_bibkey[n1] then
      table.insert(out, masked:sub(pos, s - 1))
      local keys = { num_to_bibkey[n1] }
      local cur_end = e
      while true do
        local ns, ne, next_num = masked:find("^,%s*%[(%d+)%]", cur_end + 1)
        if ns then
          local nk = tonumber(next_num)
          if nk and num_to_bibkey[nk] then
            table.insert(keys, num_to_bibkey[nk])
            cur_end = ne
          else
            break
          end
        else
          break
        end
      end
      table.insert(out, "\\cite{" .. table.concat(keys, ",") .. "}")
      pos = cur_end + 1
    else
      table.insert(out, masked:sub(pos, e))
      pos = e + 1
    end
  end
  local result = table.concat(out)

  -- 3. IEEE non-breaking spaces before figure/table/section numbers and pure 7-bit ASCII symbols
  result = result:gsub("Fig%.%s+(%d+)", "Fig.~%1")
  result = result:gsub("Tables%s+([IVX]+)", "Tables~%1")
  result = result:gsub("Table%s+([IVX]+)", "Table~%1")
  result = result:gsub("Section%s+([IVX]+)", "Section~%1")
  result = result:gsub("µ", "\\ensuremath{\\mu}")
  result = result:gsub("×", "\\ensuremath{\\times}")

  result = unmask_texttt_spans(result, saved)
  -- Also sanitize bare Unicode micro/times inside restored code spans if any
  result = result:gsub("µ", "\\ensuremath{\\mu}")
  result = result:gsub("×", "\\ensuremath{\\times}")
  return result
end

local function blocks_to_clean_latex(blks)
  local tex = pandoc.write(pandoc.Pandoc(blks), "latex")
  tex = tex:gsub("^%s+", ""):gsub("%s+$", "")
  tex = convert_numeric_cites_in_tex(tex)
  return tex
end

local function render_latex_table(tbl, caption_override, table_idx, footnote_tex)
  local ncols = #tbl.colspecs
  local aligns = {}
  local max_len = {}
  for c = 1, ncols do
    max_len[c] = 0
    local al = tostring(tbl.colspecs[c][1])
    if al:match("AlignRight") then
      aligns[c] = "r"
    elseif al:match("AlignCenter") then
      aligns[c] = "c"
    else
      aligns[c] = "l"
    end
  end

  local function measure_row(row)
    for c, cell in ipairs(row.cells) do
      local slen = #stringify_trim(cell.contents)
      if slen > (max_len[c] or 0) then
        max_len[c] = slen
      end
    end
  end

  if tbl.head and tbl.head.rows then
    for _, row in ipairs(tbl.head.rows) do measure_row(row) end
  end
  for _, body in ipairs(tbl.bodies) do
    for _, row in ipairs(body.body) do measure_row(row) end
  end

  local max_cell = 0
  for c = 1, ncols do
    if max_len[c] > max_cell then max_cell = max_len[c] end
  end

  -- Prose-rich tables (any cell > 60 chars) use native readable tabularx wrapping (8pt IEEE font);
  -- compact numeric tables use standard tabular scaled cleanly to \textwidth.
  local use_tabularx = (max_cell > 60) and (ncols <= 4)

  local col_spec = ""
  if use_tabularx then
    if ncols == 3 then
      col_spec = "@{}>{\\raggedright\\arraybackslash}p{0.23\\textwidth}>{\\raggedright\\arraybackslash}X>{\\raggedright\\arraybackslash}X@{}"
    elseif ncols == 4 and max_len[2] > 120 then
      -- 4-column Residual Risks table (Table VII): wide columns 2 and 4
      col_spec = "@{}>{\\raggedright\\arraybackslash}p{0.17\\textwidth}>{\\raggedright\\arraybackslash}X>{\\raggedright\\arraybackslash}p{0.22\\textwidth}>{\\raggedright\\arraybackslash}X@{}"
    elseif ncols == 4 then
      -- 4-column Split/Merge/Dual-Tier table (Table V)
      col_spec = "@{}>{\\raggedright\\arraybackslash}p{0.26\\textwidth}>{\\raggedright\\arraybackslash}p{0.22\\textwidth}>{\\raggedright\\arraybackslash}p{0.20\\textwidth}>{\\raggedright\\arraybackslash}X@{}"
    else
      local specs = {}
      for _ = 1, ncols do table.insert(specs, ">{\\raggedright\\arraybackslash}X") end
      col_spec = "@{}" .. table.concat(specs, "") .. "@{}"
    end
  else
    col_spec = "@{}" .. table.concat(aligns, "") .. "@{}"
  end

  local lines = {}
  table.insert(lines, "\\begin{table*}[!t]")
  table.insert(lines, "\\centering")
  if caption_override and caption_override ~= "" then
    table.insert(lines, "\\caption{" .. caption_override .. "}")
  end
  table.insert(lines, "\\label{tab:t" .. tostring(table_idx) .. "}")
  table.insert(lines, "\\footnotesize")
  table.insert(lines, "\\setlength{\\tabcolsep}{4pt}")
  if use_tabularx then
    table.insert(lines, "\\renewcommand{\\arraystretch}{1.15}")
    table.insert(lines, "\\begin{tabularx}{\\textwidth}{" .. col_spec .. "}")
  else
    table.insert(lines, "\\resizebox{\\textwidth}{!}{%")
    table.insert(lines, "\\begin{tabular}{" .. col_spec .. "}")
  end
  table.insert(lines, "\\toprule")

  if tbl.head and tbl.head.rows then
    for _, row in ipairs(tbl.head.rows) do
      local cells = {}
      for _, cell in ipairs(row.cells) do
        local cell_tex = blocks_to_clean_latex(cell.contents):gsub("%s+", " ")
        table.insert(cells, "\\textbf{" .. cell_tex .. "}")
      end
      table.insert(lines, table.concat(cells, " & ") .. " \\\\")
    end
    if #tbl.head.rows > 0 then
      table.insert(lines, "\\midrule")
    end
  end

  for _, body in ipairs(tbl.bodies) do
    for _, row in ipairs(body.body) do
      local cells = {}
      for _, cell in ipairs(row.cells) do
        local cell_tex = blocks_to_clean_latex(cell.contents):gsub("%s+", " ")
        table.insert(cells, cell_tex)
      end
      table.insert(lines, table.concat(cells, " & ") .. " \\\\")
    end
  end

  table.insert(lines, "\\bottomrule")
  if use_tabularx then
    table.insert(lines, "\\end{tabularx}")
  else
    table.insert(lines, "\\end{tabular}%")
    table.insert(lines, "}")
  end
  if footnote_tex and footnote_tex ~= "" then
    table.insert(lines, "\\vspace{3pt}")
    table.insert(lines, "\\par\\noindent\\begin{minipage}{\\textwidth}\\scriptsize " .. footnote_tex .. "\\end{minipage}")
  end
  table.insert(lines, "\\end{table*}")
  return pandoc.RawBlock("latex", table.concat(lines, "\n"))
end

local function extract_single_image(block)
  if block.t == "Para" and #block.content == 1 and block.content[1].t == "Image" then
    return block.content[1]
  end
  return nil
end

function Pandoc(doc)
  local is_latex = FORMAT:match("latex") ~= nil
  local blocks = pandoc.List()
  local title_seen = false
  local in_abstract = false
  local in_references = false
  local pending_table_caption = nil
  local table_idx = 0

  local i = 1
  local n = #doc.blocks
  while i <= n do
    local block = doc.blocks[i]

    -- 1. Capture Manuscript Title from first H1
    if block.t == "Header" and block.level == 1 and not title_seen then
      doc.meta.title = pandoc.MetaInlines(block.content)
      title_seen = true

    -- 2. Skip HorizontalRule separators in IEEEtran LaTeX
    elseif is_latex and block.t == "HorizontalRule" then
      -- omit Markdown horizontal rules in IEEEtran LaTeX

    -- 3. Handle Section Headers
    elseif block.t == "Header" then
      local heading_text = stringify_trim(block.content)
      local lower_text = heading_text:lower()

      if lower_text == "references" and is_latex then
        in_references = true
        in_abstract = false
      elseif lower_text == "abstract" then
        in_abstract = true
        in_references = false
        if not is_latex then
          block.level = 1
          block.classes:insert("unnumbered")
          blocks:insert(block)
        end
      else
        in_abstract = false
        in_references = false
        if block.level > 1 then
          block.level = block.level - 1
        end

        if is_latex then
          if unnumbered_titles[lower_text] then
            local sec_tex = "\\section*{" .. heading_text .. "}"
            blocks:insert(pandoc.RawBlock("latex", sec_tex))
          else
            if #block.content >= 2 and block.content[1].t == "Str" and block.content[2].t == "Space" then
              local first_tok = block.content[1].text
              if (block.level == 1 and first_tok:match("^[IVX]+%.$"))
                or (block.level == 2 and first_tok:match("^[A-Z]%.$"))
                or (block.level == 3 and first_tok:match("^%d+%)$")) then
                block.content:remove(1)
                block.content:remove(1)
              end
            end
            local clean_title = blocks_to_clean_latex({ pandoc.Plain(block.content) })
            local cmd = "section"
            if block.level == 2 then cmd = "subsection"
            elseif block.level >= 3 then cmd = "subsubsection" end
            blocks:insert(pandoc.RawBlock("latex", "\\" .. cmd .. "{" .. clean_title .. "}"))
          end
        else
          blocks:insert(block)
        end
      end

    -- 4. Skip manual Markdown reference entries in LaTeX (handled by \bibliography{references})
    elseif is_latex and in_references then
      -- omit manual Markdown reference paragraphs in LaTeX

    -- 5. Extract Abstract & Index Terms in LaTeX mode
    elseif is_latex and in_abstract and block.t == "Para" then
      local para_str = stringify_trim(block)
      if para_str:match("^Index Terms[—%-:]") then
        local kw = para_str:gsub("^Index Terms%s*[—%-:]+%s*", ""):gsub("%.$", "")
        doc.meta.keywords_line = pandoc.MetaInlines({ pandoc.RawInline("latex", kw) })
        in_abstract = false
      else
        local abs_tex = blocks_to_clean_latex({ block })
        doc.meta.abstract = pandoc.MetaBlocks({ pandoc.RawBlock("latex", abs_tex) })
      end

    elseif is_latex and block.t == "Para" and stringify_trim(block):match("^Index Terms[—%-:]") then
      local para_str = stringify_trim(block)
      local kw = para_str:gsub("^Index Terms%s*[—%-:]+%s*", ""):gsub("%.$", "")
      doc.meta.keywords_line = pandoc.MetaInlines({ pandoc.RawInline("latex", kw) })
      in_abstract = false

    -- 6. Convert Image + "*Fig. X. ...*" Caption into IEEEtran \begin{figure*}[!t] in LaTeX
    elseif is_latex and extract_single_image(block) ~= nil then
      local img = extract_single_image(block)
      local src_pdf = img.src:gsub("%.svg$", ".pdf")
      local stem = img.src:match("([^/]+)%.%w+$") or "fig"
      local cap_tex = ""
      if i + 1 <= n and doc.blocks[i + 1].t == "Para" then
        local next_str = stringify_trim(doc.blocks[i + 1])
        if next_str:match("^Fig%.%s*%d+%.") then
          local next_blk = doc.blocks[i + 1]
          local inlines = next_blk.content
          if #inlines == 1 and inlines[1].t == "Emph" then
            inlines = inlines[1].content
          end
          cap_tex = blocks_to_clean_latex({ pandoc.Plain(inlines) })
          cap_tex = cap_tex:gsub("^Fig%.%s*~?%d+%.%s*", "")
          i = i + 1
        end
      end
      if cap_tex == "" then
        cap_tex = blocks_to_clean_latex({ pandoc.Plain(img.caption) })
      end
      local fig_lines = {
        "\\begin{figure*}[!t]",
        "\\centering",
        "\\includegraphics[width=0.94\\textwidth]{" .. src_pdf .. "}",
        "\\caption{" .. cap_tex .. "}",
        "\\label{fig:" .. stem .. "}",
        "\\end{figure*}",
      }
      blocks:insert(pandoc.RawBlock("latex", table.concat(fig_lines, "\n")))

    -- 7. Detect IEEE "**TABLE I. ...**" caption paragraphs preceding a Table in LaTeX
    elseif is_latex and block.t == "Para" and stringify_trim(block):match("^TABLE [IVX]+[%.%s—:]") then
      local inlines = block.content
      if #inlines == 1 and inlines[1].t == "Strong" then
        inlines = inlines[1].content
      end
      local cap_tex = blocks_to_clean_latex({ pandoc.Plain(inlines) })
      cap_tex = cap_tex:gsub("^TABLE [IVX]+[%.%s—:]+", "")
      pending_table_caption = cap_tex

    -- 8. Convert Tables (plus any immediately following italicized "*..." footnote) to IEEEtran table*
    elseif is_latex and block.t == "Table" then
      table_idx = table_idx + 1
      local fn_tex = nil
      if i + 1 <= n and doc.blocks[i + 1].t == "Para" then
        local next_blk = doc.blocks[i + 1]
        local next_str = stringify_trim(next_blk)
        if next_str:sub(1, 1) == "*" and #next_blk.content == 1 and next_blk.content[1].t == "Emph" then
          fn_tex = blocks_to_clean_latex({ next_blk })
          i = i + 1
        end
      end
      blocks:insert(render_latex_table(block, pending_table_caption, table_idx, fn_tex))
      pending_table_caption = nil

    -- 9. Convert ordinary paragraphs/lists in LaTeX mode with native \cite{...}
    elseif is_latex then
      if pending_table_caption ~= nil then
        blocks:insert(pandoc.RawBlock("latex", pending_table_caption))
        pending_table_caption = nil
      end
      local blk_tex = blocks_to_clean_latex({ block })
      blocks:insert(pandoc.RawBlock("latex", blk_tex))

    else
      blocks:insert(block)
    end

    i = i + 1
  end

  doc.blocks = blocks
  return doc
end
