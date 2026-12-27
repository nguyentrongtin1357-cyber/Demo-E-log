// Nạp các module theo đúng thứ tự phụ thuộc (giống thứ tự thẻ <script> trong index.html).
const config = require("../js/config");
const data = require("../js/data/orders");
const crypto = require("../js/core/crypto");
const format = require("../js/core/format");
const accessPolicy = require("../js/core/accessPolicy");
const authPolicy = require("../js/core/authPolicy");
const hashChain = require("../js/core/hashChain");
const codLedger = require("../js/core/codLedger");
const signedLink = require("../js/core/signedLink");

module.exports = { config, data, crypto, format, accessPolicy, authPolicy, hashChain, codLedger, signedLink };
