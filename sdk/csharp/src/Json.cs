using System;
using System.Collections;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace Wardfix
{
    /// <summary>
    /// A strict reader for JSON (RFC 8259) and a small writer. The README gives the reason for having one.
    /// Objects become Dictionary&lt;string, object&gt;, arrays List&lt;object&gt;, whole numbers long, other numbers double.
    /// Refused with FormatException: bytes that are not UTF-8, a field that appears twice in one object, more than
    /// <see cref="MaxDepth"/> levels, anything after the value, and everything else the RFC does not allow.
    /// </summary>
    internal static class Json
    {
        internal const int MaxDepth = 64;

        private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false, true);

        /// <summary>The outermost value must be an object.</summary>
        internal static Dictionary<string, object> ReadObject(byte[] utf8)
        {
            var found = Read(utf8) as Dictionary<string, object>;
            if (found == null) throw new FormatException("not a JSON object");
            return found;
        }

        internal static object Read(byte[] utf8)
        {
            var reader = new Reader(utf8);
            object value = reader.Value(0);
            reader.End();
            return value;
        }

        // Works on the bytes, so that an answer with a large file inside is not copied into one more large text.
        private sealed class Reader
        {
            private readonly byte[] _b;
            private int _i;

            internal Reader(byte[] bytes)
            {
                _b = bytes;
            }

            private static FormatException Bad()
            {
                return new FormatException("not valid JSON");
            }

            private void Space()
            {
                while (_i < _b.Length && (_b[_i] == ' ' || _b[_i] == '\t' || _b[_i] == '\n' || _b[_i] == '\r')) _i++;
            }

            internal void End()
            {
                Space();
                if (_i != _b.Length) throw Bad();
            }

            private byte Next()
            {
                if (_i >= _b.Length) throw Bad();
                return _b[_i];
            }

            internal object Value(int depth)
            {
                Space();
                switch (Next())
                {
                    case (byte)'{': return Object(depth + 1);
                    case (byte)'[': return Array(depth + 1);
                    case (byte)'"': return Text();
                    case (byte)'t': Word("true"); return true;
                    case (byte)'f': Word("false"); return false;
                    case (byte)'n': Word("null"); return null;
                    default: return Number();
                }
            }

            private void Word(string word)
            {
                foreach (char c in word)
                {
                    if (Next() != c) throw Bad();
                    _i++;
                }
            }

            private Dictionary<string, object> Object(int depth)
            {
                if (depth > MaxDepth) throw Bad();
                var found = new Dictionary<string, object>(StringComparer.Ordinal);
                _i++;
                Space();
                if (Next() == '}')
                {
                    _i++;
                    return found;
                }
                while (true)
                {
                    Space();
                    if (Next() != '"') throw Bad();
                    string name = Text();
                    Space();
                    if (Next() != ':') throw Bad();
                    _i++;
                    object value = Value(depth);
                    if (found.ContainsKey(name)) throw new FormatException("a field appears twice");
                    found.Add(name, value);
                    Space();
                    byte c = Next();
                    _i++;
                    if (c == '}') return found;
                    if (c != ',') throw Bad();
                }
            }

            private List<object> Array(int depth)
            {
                if (depth > MaxDepth) throw Bad();
                var found = new List<object>();
                _i++;
                Space();
                if (Next() == ']')
                {
                    _i++;
                    return found;
                }
                while (true)
                {
                    found.Add(Value(depth));
                    Space();
                    byte c = Next();
                    _i++;
                    if (c == ']') return found;
                    if (c != ',') throw Bad();
                }
            }

            private string Text()
            {
                _i++;
                StringBuilder all = null;
                int start = _i;
                while (true)
                {
                    byte c = Next();
                    if (c < 0x20) throw Bad();
                    if (c != '"' && c != '\\')
                    {
                        _i++;
                        continue;
                    }
                    string piece;
                    try
                    {
                        piece = Utf8.GetString(_b, start, _i - start);
                    }
                    catch (DecoderFallbackException)
                    {
                        throw Bad();
                    }
                    _i++;
                    if (c == '"') return all == null ? piece : all.Append(piece).ToString();
                    if (all == null) all = new StringBuilder();
                    all.Append(piece).Append(Escape());
                    start = _i;
                }
            }

            private char Escape()
            {
                byte c = Next();
                _i++;
                switch (c)
                {
                    case (byte)'"': return '"';
                    case (byte)'\\': return '\\';
                    case (byte)'/': return '/';
                    case (byte)'b': return '\b';
                    case (byte)'f': return '\f';
                    case (byte)'n': return '\n';
                    case (byte)'r': return '\r';
                    case (byte)'t': return '\t';
                    case (byte)'u': break;
                    default: throw Bad();
                }
                int code = 0;
                for (int k = 0; k < 4; k++)
                {
                    int digit = HexDigit(Next());
                    if (digit < 0) throw Bad();
                    code = code * 16 + digit;
                    _i++;
                }
                return (char)code;
            }

            private static int HexDigit(byte c)
            {
                if (c >= '0' && c <= '9') return c - '0';
                if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                return -1;
            }

            private bool Digits()
            {
                int start = _i;
                while (_i < _b.Length && _b[_i] >= '0' && _b[_i] <= '9') _i++;
                return _i > start;
            }

            private bool Skip(char wanted)
            {
                if (_i >= _b.Length || _b[_i] != wanted) return false;
                _i++;
                return true;
            }

            private object Number()
            {
                int start = _i;
                Skip('-');
                if (!Skip('0') && !Digits()) throw Bad();
                bool whole = true;
                if (Skip('.'))
                {
                    whole = false;
                    if (!Digits()) throw Bad();
                }
                if (Skip('e') || Skip('E'))
                {
                    whole = false;
                    if (!Skip('+')) Skip('-');
                    if (!Digits()) throw Bad();
                }
                string text = Encoding.ASCII.GetString(_b, start, _i - start);
                long number;
                if (whole && long.TryParse(text, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out number)) return number;
                // Not a whole number, or one far beyond 2^53: no rule of the protocol accepts either. The value is only passed on.
                double other;
                return double.TryParse(text, NumberStyles.Float, CultureInfo.InvariantCulture, out other) ? other : double.NaN;
            }
        }

        /// <summary>Only ASCII comes out, so no encoding on the way can change it.</summary>
        internal static string Write(object value)
        {
            var text = new StringBuilder();
            Write(text, value, 0);
            return text.ToString();
        }

        internal static byte[] WriteBytes(object value)
        {
            return Encoding.ASCII.GetBytes(Write(value));
        }

        private static void Write(StringBuilder to, object value, int depth)
        {
            if (depth > MaxDepth) throw new ArgumentException("a value is nested too deeply");
            if (value == null) to.Append("null");
            else if (value is string) Quote(to, (string)value);
            else if (value is char) Quote(to, value.ToString());
            else if (value is bool) to.Append((bool)value ? "true" : "false");
            else if (value is int || value is long || value is short || value is byte || value is sbyte || value is ushort || value is uint
                     || value is ulong || value is decimal)
                to.Append(((IFormattable)value).ToString(null, CultureInfo.InvariantCulture));
            else if (value is double || value is float)
            {
                double number = Convert.ToDouble(value, CultureInfo.InvariantCulture);
                if (double.IsNaN(number) || double.IsInfinity(number)) throw new ArgumentException("JSON has no form for this number");
                to.Append(((IFormattable)value).ToString("R", CultureInfo.InvariantCulture));
            }
            else if (value is IDictionary)
            {
                to.Append('{');
                bool first = true;
                foreach (DictionaryEntry entry in (IDictionary)value)
                {
                    var name = entry.Key as string;
                    if (name == null) throw new ArgumentException("the names of an object must be text");
                    if (!first) to.Append(',');
                    first = false;
                    Quote(to, name);
                    to.Append(':');
                    Write(to, entry.Value, depth + 1);
                }
                to.Append('}');
            }
            else if (value is IEnumerable)
            {
                to.Append('[');
                bool first = true;
                foreach (object item in (IEnumerable)value)
                {
                    if (!first) to.Append(',');
                    first = false;
                    Write(to, item, depth + 1);
                }
                to.Append(']');
            }
            else throw new ArgumentException("a value of the type " + value.GetType().Name + " cannot be sent");
        }

        private static void Quote(StringBuilder to, string text)
        {
            to.Append('"');
            foreach (char c in text)
            {
                if (c == '"' || c == '\\') to.Append('\\').Append(c);
                else if (c >= ' ' && c <= '~') to.Append(c);
                else to.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
            }
            to.Append('"');
        }

        // -- reading fields: null, or false, when the value is missing or of another kind --

        internal static object Get(Dictionary<string, object> from, string name)
        {
            object value;
            return from != null && from.TryGetValue(name, out value) ? value : null;
        }

        internal static string Text(Dictionary<string, object> from, string name)
        {
            return Get(from, name) as string;
        }

        internal static Dictionary<string, object> Child(Dictionary<string, object> from, string name)
        {
            return Get(from, name) as Dictionary<string, object>;
        }

        internal static bool IsTrue(Dictionary<string, object> from, string name)
        {
            object value = Get(from, name);
            return value is bool && (bool)value;
        }

        /// <summary>A whole number within the limits. true, "5" and 5.0 are none.</summary>
        internal static long? Whole(object value, long low, long high)
        {
            if (!(value is long)) return null;
            var number = (long)value;
            return number >= low && number <= high ? number : (long?)null;
        }

        internal static long? Whole(Dictionary<string, object> from, string name, long low, long high)
        {
            return Whole(Get(from, name), low, high);
        }
    }
}
