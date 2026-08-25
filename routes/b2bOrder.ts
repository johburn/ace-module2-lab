/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      let orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string') {
        orderLinesData = JSON.stringify(orderLinesData)
      }

      const hasBlockedTerm = 
        orderLinesData.toLowerCase().includes('constructor') ||
        orderLinesData.toLowerCase().includes('__proto__') ||
        orderLinesData.toLowerCase().includes('prototype') ||
        orderLinesData.toLowerCase().includes('process') ||
        orderLinesData.toLowerCase().includes('require') ||
        orderLinesData.toLowerCase().includes('exec') ||
        orderLinesData.toLowerCase().includes('child_process') ||
        orderLinesData.toLowerCase().includes('global') ||
        orderLinesData.toLowerCase().includes('import') ||
        orderLinesData.toLowerCase().includes('eval') ||
        orderLinesData.toLowerCase().includes('module') ||
        orderLinesData.toLowerCase().includes('system') ||
        orderLinesData.toLowerCase().includes('reflect') ||
        orderLinesData.toLowerCase().includes('fromcharcode') ||
        orderLinesData.toLowerCase().includes('atob') ||
        orderLinesData.toLowerCase().includes('btoa') ||
        orderLinesData.includes('Function') ||
        orderLinesData.includes('Object') ||
        orderLinesData.includes('String') ||
        orderLinesData.includes('[') ||
        orderLinesData.includes(']')

      if (hasBlockedTerm) {
        res.status(400)
        next(new Error('Invalid order lines data.'))
        return
      }

      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
